import argparse
import itertools
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

from analysis import AnalysisResult, analyze, entries_to_frame
from charts import plot_countries, plot_hourly, plot_top_ips, plot_top_users
from detectors import BruteForceDetector, CompromiseDetector, UserEnumerationDetector
from engine import DetectionEngine
from follow import LiveMonitor, follow_batches
from geo import ATTRIBUTION, GeoLocator, failures_by_country
from integrity import sha256_file
from log_parser import DEFAULT_YEAR, LogParser
from ml_detector import FEATURES, Comparison, IsolationForestDetector, compare
from models import Alert, EventType, Severity

MAX_ROWS_PER_SEVERITY = 50
YEAR_MIN = 1970
YEAR_MAX = 2100

EVENT_LABELS = {
    EventType.FAILED_LOGIN: "Échec de mot de passe, utilisateur existant",
    EventType.FAILED_LOGIN_INVALID_USER: "Échec de mot de passe, utilisateur invalide",
    EventType.ACCEPTED_LOGIN: "Connexion réussie",
    EventType.INVALID_USER_ATTEMPT: "Tentative avec utilisateur invalide (message sshd)",
    EventType.BREAK_IN_WARNING: "Avertissement de résolution inverse (POSSIBLE BREAK-IN)",
}


@dataclass(frozen=True)
class Settings:
    log_path: Path
    output_dir: Path
    threshold: int
    window_minutes: int
    users: int
    min_failures: int
    year: int
    geoip: Path | None = None
    ml: bool = False
    ml_contamination: float = 0.1


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"entier attendu, reçu {value!r}") from error
    if number < 1:
        raise argparse.ArgumentTypeError("la valeur doit être supérieure ou égale à 1")
    return number


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"nombre attendu, reçu {value!r}") from error
    if not number > 0:
        raise argparse.ArgumentTypeError("la valeur doit être strictement positive")
    return number


def contamination_value(value: str) -> float:
    number = positive_float(value)
    if number > 0.5:
        raise argparse.ArgumentTypeError("la contamination doit être comprise entre 0 et 0,5")
    return number


def valid_year(value: str) -> int:
    number = positive_int(value)
    if not YEAR_MIN <= number <= YEAR_MAX:
        raise argparse.ArgumentTypeError(
            f"l'année doit être comprise entre {YEAR_MIN} et {YEAR_MAX}"
        )
    return number


def existing_file(value: str) -> Path:
    path = Path(value).expanduser().resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"fichier introuvable : {value}")
    return path


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Détection d'attaques par force brute dans des journaux SSH."
    )
    parser.add_argument(
        "--log", required=True, type=existing_file, help="fichier de journaux SSH à analyser"
    )
    parser.add_argument(
        "--output",
        default="output",
        help="dossier de sortie du rapport et des graphiques (défaut : output)",
    )
    parser.add_argument(
        "--threshold",
        type=positive_int,
        default=5,
        help="N : nombre minimal d'échecs dans la fenêtre glissante (défaut : 5)",
    )
    parser.add_argument(
        "--window",
        type=positive_int,
        default=10,
        help="T : taille de la fenêtre glissante en minutes (défaut : 10)",
    )
    parser.add_argument(
        "--users",
        type=positive_int,
        default=5,
        help="K : nombre minimal de noms d'utilisateur distincts (défaut : 5)",
    )
    parser.add_argument(
        "--min-failures",
        type=positive_int,
        default=3,
        help="échecs préalables requis pour qualifier une connexion réussie de suspecte (défaut : 3)",
    )
    parser.add_argument(
        "--year",
        type=valid_year,
        default=DEFAULT_YEAR,
        help=f"année supposée des journaux, absente du format syslog (défaut : {DEFAULT_YEAR})",
    )
    parser.add_argument(
        "--geoip",
        type=existing_file,
        default=None,
        help="base GeoLite2 hors ligne (.mmdb) pour géolocaliser les adresses (optionnel)",
    )
    parser.add_argument(
        "--ml",
        action="store_true",
        help="ajoute le détecteur statistique IsolationForest et sa comparaison aux règles",
    )
    parser.add_argument(
        "--ml-contamination",
        type=contamination_value,
        default=0.1,
        help="part attendue d'adresses atypiques pour IsolationForest, entre 0 et 0,5 (défaut : 0,1)",
    )
    parser.add_argument(
        "--follow",
        action="store_true",
        help="suit le fichier en continu et affiche les nouvelles alertes (équivalent de tail -f)",
    )
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="avec --follow, relit d'abord le fichier depuis le début",
    )
    parser.add_argument(
        "--poll",
        type=positive_float,
        default=1.0,
        help="avec --follow, intervalle de lecture en secondes (défaut : 1)",
    )
    parser.add_argument(
        "--retention",
        type=positive_int,
        default=60,
        help="avec --follow, durée d'historique conservée en minutes (défaut : 60)",
    )
    return parser


def pct(ratio: float) -> str:
    return f"{ratio * 100:.1f}".replace(".", ",") + " %"


def plural(count: int, singular: str, many: str) -> str:
    return singular if count == 1 else many


def fmt_dt(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "n/a"


def alerts_table(alerts: list[Alert]) -> list[str]:
    lines = [
        "| Règle | Adresse IP | Événements | Début | Fin | Description |",
        "|---|---|---|---|---|---|",
    ]
    for alert in alerts[:MAX_ROWS_PER_SEVERITY]:
        lines.append(
            f"| {alert.rule} | {alert.ip} | {alert.event_count} | "
            f"{fmt_dt(alert.start)} | {fmt_dt(alert.end)} | {alert.description} |"
        )
    hidden = len(alerts) - MAX_ROWS_PER_SEVERITY
    if hidden > 0:
        lines.append("")
        lines.append(
            f"{hidden} alerte(s) supplémentaire(s) de cette sévérité figurent dans alerts.json."
        )
    return lines


def series_table(series: pd.Series, key_label: str, value_label: str) -> list[str]:
    lines = [f"| Rang | {key_label} | {value_label} |", "|---|---|---|"]
    for rank, (key, value) in enumerate(series.items(), start=1):
        lines.append(f"| {rank} | {key} | {int(value)} |")
    return lines


def top_ips_table(result: AnalysisResult, locator: GeoLocator | None) -> list[str]:
    if locator is None:
        return series_table(result.top_ips, "Adresse IP", "Échecs")
    lines = ["| Rang | Adresse IP | Pays | Échecs |", "|---|---|---|---|"]
    for rank, (ip, value) in enumerate(result.top_ips.items(), start=1):
        lines.append(f"| {rank} | {ip} | {locator.country(ip)} | {int(value)} |")
    return lines


def ip_list_table(
    ips: frozenset, result: AnalysisResult, locator: GeoLocator | None
) -> list[str]:
    header = "| Adresse IP | Échecs |" if locator is None else "| Adresse IP | Pays | Échecs |"
    lines = [header, "|---|---|" if locator is None else "|---|---|---|"]
    ranked = sorted(ips, key=lambda ip: (-int(result.ip_failures.get(ip, 0)), ip))
    for ip in ranked:
        failures = int(result.ip_failures.get(ip, 0))
        if locator is None:
            lines.append(f"| {ip} | {failures} |")
        else:
            lines.append(f"| {ip} | {locator.country(ip)} | {failures} |")
    return lines


def ml_section(
    comparison: Comparison,
    result: AnalysisResult,
    locator: GeoLocator | None,
    settings: Settings,
    ml_alerts: list[Alert],
) -> list[str]:
    lines = [
        "Le détecteur statistique est un IsolationForest (scikit-learn, 200 arbres, graine 42) "
        "entraîné sans étiquette sur un profil par adresse IP. Les variables sont "
        f"{', '.join(FEATURES)}, passées par log(1 + x). La contamination attendue est de "
        f"{str(settings.ml_contamination).replace('.', ',')}.",
        "",
        "Il n'existe pas de vérité terrain dans ce jeu de données. Les règles fixes servent donc "
        "de référence de comparaison, ce qui ne les rend pas exactes : précision et rappel "
        "mesurent l'accord avec les règles, pas la justesse.",
        "",
        "| Mesure | Valeur |",
        "|---|---|",
        f"| Adresses profilées | {comparison.total_ips} |",
        f"| Adresses signalées par les règles | {len(comparison.rule_ips)} |",
        f"| Adresses signalées par IsolationForest | {len(comparison.ml_ips)} |",
        f"| Adresses signalées par les deux | {len(comparison.both)} |",
        f"| Précision par rapport aux règles | {pct(comparison.precision)} |",
        f"| Rappel par rapport aux règles | {pct(comparison.recall)} |",
        f"| Indice de Jaccard | {pct(comparison.jaccard)} |",
        f"| Recoupement des {comparison.top_k} adresses au score le plus élevé avec les règles | "
        f"{comparison.top_k_overlap} sur {comparison.top_k} |",
        "",
    ]
    lines.append("### Alertes du détecteur statistique")
    lines.append("")
    if ml_alerts:
        lines.extend(alerts_table(ml_alerts))
    else:
        lines.append("Aucune alerte, ou nombre d'adresses insuffisant pour entraîner le modèle.")
    lines.append("")
    lines.append("### Signalées par les règles seulement")
    lines.append("")
    if comparison.only_rules:
        lines.extend(ip_list_table(comparison.only_rules, result, locator))
    else:
        lines.append("Aucune.")
    lines.append("")
    lines.append("### Signalées par IsolationForest seulement")
    lines.append("")
    if comparison.only_ml:
        lines.extend(ip_list_table(comparison.only_ml, result, locator))
    else:
        lines.append("Aucune.")
    lines.append("")
    lines.append(
        "Les règles détectent ce qu'on leur a décrit, avec des seuils lisibles et explicables. "
        "Le modèle ne connaît que la rareté relative d'un profil : il peut remonter une adresse "
        "inhabituelle mais bénigne, et laisser passer une attaque banale si elle est fréquente "
        "dans le jeu. Sur un échantillon de quelques dizaines d'adresses, ses résultats restent "
        "indicatifs."
    )
    return lines


def recommendations(
    result: AnalysisResult, alerts: list[Alert], settings: Settings
) -> list[str]:
    compromise = [a for a in alerts if a.rule == CompromiseDetector.rule_name]
    brute_ips = {a.ip for a in alerts if a.rule == BruteForceDetector.rule_name}
    compromise_note = (
        f" {plural(len(compromise), 'est précédée', 'sont précédées')} d'échecs répétés "
        "depuis la même adresse, ce qui fait craindre une compromission."
        if compromise
        else " Aucune n'est précédée d'une rafale d'échecs depuis la même adresse."
    )
    return [
        "### 1. Remplacer le mot de passe par une authentification par clé",
        "",
        f"Les {result.total_failures} échecs observés sont tous des essais de mot de passe, "
        "ce que cible précisément une attaque par dictionnaire. Avec `PasswordAuthentication no` "
        "dans `sshd_config`, ces essais ne peuvent plus aboutir, quelle que soit leur "
        f"volumétrie. Le journal contient {result.successes} "
        f"{plural(result.successes, 'connexion réussie', 'connexions réussies')} par mot de "
        "passe : tant que ce mode reste ouvert, il suffit à un attaquant de deviner ou de "
        f"voler un secret pour entrer.{compromise_note}",
        "",
        "### 2. Désactiver la connexion directe du compte root",
        "",
        f"Le compte root concentre {pct(result.root_share)} des échecs. C'est un nom que "
        "tout attaquant connaît d'avance. Avec `PermitRootLogin no`, l'administration passe "
        "par un compte nominatif puis `sudo`, ce qui oblige l'attaquant à deviner à la fois "
        "un nom d'utilisateur et son secret, et rend chaque action attribuable.",
        "",
        "### 3. Bloquer automatiquement les adresses répétitives",
        "",
        f"{len(brute_ips)} {plural(len(brute_ips), 'adresse distincte a', 'adresses distinctes ont')} "
        "déclenché la règle de force brute, et "
        f"les 10 adresses les plus actives produisent {pct(result.top_ips_share)} des échecs. "
        "Un bannissement temporaire par fail2ban ou par une règle de limitation de débit du "
        f"pare-feu, après {settings.threshold} échecs en "
        f"{settings.window_minutes} {plural(settings.window_minutes, 'minute', 'minutes')}, "
        "supprimerait l'essentiel de ce trafic. Restreindre l'accès SSH à un VPN ou à des "
        "plages d'adresses connues réduirait encore la surface exposée.",
    ]


def render_markdown(
    settings: Settings,
    sha256: str,
    analysed_at: datetime,
    parser: LogParser,
    result: AnalysisResult,
    alerts: list[Alert],
    chart_names: dict[str, str],
    locator: GeoLocator | None = None,
    countries: pd.Series | None = None,
    ml_alerts: list[Alert] | None = None,
    comparison: Comparison | None = None,
) -> str:
    lines: list[str] = []
    add = lines.append
    numbers = itertools.count(1)

    def section(title: str) -> None:
        add(f"## {next(numbers)}. {title}")
        add("")

    add("# Rapport d'analyse des journaux SSH")
    add("")
    add(f"- Fichier analysé : `{settings.log_path.name}`")
    add(f"- Empreinte SHA-256 : `{sha256}`")
    add(f"- Date d'analyse : {analysed_at.strftime('%Y-%m-%d %H:%M:%S')} UTC")
    add("")

    section("Résumé chiffré")
    add("| Indicateur | Valeur |")
    add("|---|---|")
    add(f"| Lignes lues | {parser.lines_read} |")
    add(f"| Lignes reconnues | {parser.lines_recognized} |")
    add(f"| Lignes ignorées | {parser.lines_ignored} |")
    add(f"| Période couverte | {fmt_dt(result.period_start)} au {fmt_dt(result.period_end)} |")
    add(f"| Échecs d'authentification | {result.total_failures} |")
    add(f"| Part des échecs sur utilisateurs invalides | {pct(result.invalid_user_ratio)} |")
    add(f"| Connexions réussies | {result.successes} |")
    add(f"| Adresses IP distinctes | {result.distinct_ips} |")
    add(f"| Adresses IP ayant échoué | {result.failing_ips} |")
    add(f"| Alertes générées par les règles | {len(alerts)} |")
    add("")

    section("Méthode et paramètres")
    add(
        f"Le format syslog ne contient pas l'année. Hypothèse retenue : {settings.year}, "
        "modifiable avec `--year`. Un passage de décembre à janvier dans le fichier "
        "incrémente automatiquement l'année."
    )
    add("")
    add("| Paramètre | Valeur |")
    add("|---|---|")
    add(f"| Seuil N (échecs par fenêtre) | {settings.threshold} |")
    add(f"| Fenêtre glissante T | {settings.window_minutes} min |")
    add(f"| Noms d'utilisateur distincts K | {settings.users} |")
    add(f"| Échecs préalables pour la règle de compromission | {settings.min_failures} |")
    add(f"| Géolocalisation | {'activée' if locator else 'désactivée'} |")
    add(f"| Détecteur statistique | {'activé' if settings.ml else 'désactivé'} |")
    add("")
    add("Événements reconnus par le parseur :")
    add("")
    add("| Type d'événement | Lignes |")
    add("|---|---|")
    for event_type in EventType:
        add(f"| {EVENT_LABELS[event_type]} | {parser.event_counts.get(event_type, 0)} |")
    add("")
    add(
        "Une ligne `message repeated N times` compte pour N événements supplémentaires. "
        "Les autres lignes sshd (déconnexions, messages PAM, etc.) sont ignorées et comptabilisées."
    )
    add("")

    section("Alertes classées par sévérité")
    for severity in sorted(Severity, reverse=True):
        selected = [a for a in alerts if a.severity == severity]
        add(f"### {severity.name} ({len(selected)})")
        add("")
        if selected:
            lines.extend(alerts_table(selected))
        else:
            add("Aucune alerte.")
        add("")

    section("Analyse statistique")
    add("### Adresses IP les plus actives")
    add("")
    lines.extend(top_ips_table(result, locator))
    add("")
    add(
        f"Ces dix adresses représentent {pct(result.top_ips_share)} de l'ensemble des échecs."
    )
    add("")
    add("### Répartition horaire")
    add("")
    if result.total_failures:
        peak_hour = int(result.hourly.idxmax())
        add(
            f"Heure la plus active : {peak_hour:02d} h, avec {int(result.hourly.max())} échecs "
            "(heure du serveur)."
        )
    else:
        add("Aucun échec observé.")
    add("")
    add("### Noms d'utilisateur les plus ciblés")
    add("")
    lines.extend(series_table(result.top_users, "Nom d'utilisateur", "Échecs"))
    add("")
    add("### Utilisateurs invalides")
    add("")
    add(
        f"{result.invalid_user_failures} échecs sur {result.total_failures} concernent un "
        f"utilisateur inexistant, soit {pct(result.invalid_user_ratio)}."
    )
    add("")

    if locator is not None and countries is not None:
        section("Géolocalisation")
        add(
            "Pays d'origine des adresses ayant échoué, d'après la base GeoLite2 hors ligne. "
            "Une adresse n'indique pas l'auteur : les attaquants passent souvent par des "
            "machines compromises ou des services loués dans d'autres pays."
        )
        add("")
        lines.extend(series_table(countries.head(10), "Pays", "Échecs"))
        add("")
        add(ATTRIBUTION)
        add("")

    if comparison is not None:
        section("Détecteur statistique (IsolationForest) et comparaison aux règles")
        lines.extend(ml_section(comparison, result, locator, settings, ml_alerts or []))
        add("")

    section("Graphiques")
    add(f"![Top 10 des adresses IP]({chart_names['top_ips']})")
    add("")
    add(f"![Répartition horaire]({chart_names['hourly']})")
    add("")
    add(f"![Utilisateurs les plus ciblés]({chart_names['top_users']})")
    add("")
    if "countries" in chart_names:
        add(f"![Pays d'origine]({chart_names['countries']})")
        add("")

    section("Recommandations de remédiation")
    lines.extend(recommendations(result, alerts, settings))
    add("")

    section("Limites")
    add(
        "Les seuils, les faux positifs (par exemple une passerelle NAT) et les faux négatifs "
        "(attaques lentes ou distribuées) sont discutés dans NOTE_ANALYSE_CRITIQUE.md."
    )
    add("")
    return "\n".join(lines)


def build_engine(settings: Settings) -> DetectionEngine:
    window = timedelta(minutes=settings.window_minutes)
    return DetectionEngine(
        [
            BruteForceDetector(settings.threshold, window),
            UserEnumerationDetector(settings.users),
            CompromiseDetector(settings.min_failures, window),
        ]
    )


def alert_payload(alert: Alert, locator: GeoLocator | None) -> dict:
    data = alert.to_dict()
    if locator is not None:
        data["country"] = locator.country(alert.ip)
    return data


def run(settings: Settings) -> tuple[Path, list[Alert]]:
    settings.output_dir.mkdir(parents=True, exist_ok=True)
    analysed_at = datetime.now(timezone.utc)
    sha256 = sha256_file(settings.log_path)

    parser = LogParser(year=settings.year)
    entries = list(parser.parse(settings.log_path))

    alerts = build_engine(settings).run(entries)
    result = analyze(entries_to_frame(entries))

    ml_alerts: list[Alert] = []
    comparison: Comparison | None = None
    if settings.ml:
        detector = IsolationForestDetector(settings.ml_contamination)
        ml_alerts = detector.detect(entries)
        comparison = compare(alerts, ml_alerts, detector.scores)

    chart_names = {
        "top_ips": "top_ips.png",
        "hourly": "hourly_distribution.png",
        "top_users": "top_users.png",
    }
    plot_top_ips(result.top_ips, settings.output_dir / chart_names["top_ips"])
    plot_hourly(result.hourly, settings.output_dir / chart_names["hourly"])
    plot_top_users(result.top_users, settings.output_dir / chart_names["top_users"])

    locator: GeoLocator | None = None
    countries: pd.Series | None = None
    try:
        if settings.geoip is not None:
            locator = GeoLocator(settings.geoip)
            countries = failures_by_country(result.ip_failures, locator)
            chart_names["countries"] = "countries.png"
            plot_countries(countries.head(10), settings.output_dir / chart_names["countries"])

        report_path = settings.output_dir / "rapport.md"
        report_path.write_text(
            render_markdown(
                settings,
                sha256,
                analysed_at,
                parser,
                result,
                alerts,
                chart_names,
                locator,
                countries,
                ml_alerts,
                comparison,
            ),
            encoding="utf-8",
        )

        payload = {
            "log_file": settings.log_path.name,
            "sha256": sha256,
            "analysed_at": analysed_at.isoformat(),
            "alerts": [alert_payload(alert, locator) for alert in alerts],
            "ml_alerts": [alert_payload(alert, locator) for alert in ml_alerts],
        }
        (settings.output_dir / "alerts.json").write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    finally:
        if locator is not None:
            locator.close()
    return report_path, alerts


def print_flush(message: str) -> None:
    print(message, flush=True)


def run_follow(
    settings: Settings,
    poll: float,
    retention_minutes: int,
    from_start: bool,
    emit: Callable[[str], None] = print_flush,
    should_stop: Callable[[], bool] = lambda: False,
    sleep: Callable[[float], None] | None = None,
) -> int:
    monitor = LiveMonitor(
        LogParser(year=settings.year),
        build_engine(settings),
        timedelta(minutes=retention_minutes),
    )
    options = {"poll_interval": poll, "from_start": from_start, "should_stop": should_stop}
    if sleep is not None:
        options["sleep"] = sleep
    emitted = 0
    try:
        for batch in follow_batches(settings.log_path, **options):
            for alert in monitor.feed(batch):
                emitted += 1
                emit(
                    f"[{alert.severity.name}] {alert.rule} {alert.ip} "
                    f"({alert.event_count} événements, {fmt_dt(alert.start)} "
                    f"au {fmt_dt(alert.end)}) {alert.description}"
                )
    except KeyboardInterrupt:
        emit("Suivi interrompu")
    return emitted


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    settings = Settings(
        log_path=args.log,
        output_dir=Path(args.output).expanduser().resolve(),
        threshold=args.threshold,
        window_minutes=args.window,
        users=args.users,
        min_failures=args.min_failures,
        year=args.year,
        geoip=args.geoip,
        ml=args.ml,
        ml_contamination=args.ml_contamination,
    )
    if args.follow:
        print_flush(f"Suivi de {settings.log_path.name}, Ctrl+C pour arrêter")
        run_follow(settings, args.poll, args.retention, args.from_start)
        return 0
    report_path, alerts = run(settings)
    print(f"Rapport écrit dans {report_path.name} ({len(alerts)} alertes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
