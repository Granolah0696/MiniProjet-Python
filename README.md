# Détection d'attaques par force brute dans des logs SSH

Outil défensif d'analyse de journaux SSH (jeu de données Loghub, fichier `data/SSH_2k.log`).

## Installation

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

## Utilisation

```powershell
python report.py --log data\SSH_2k.log --output output
```

Avec la géolocalisation et le détecteur statistique :

```powershell
python report.py --log data\SSH_2k.log --output output --geoip geo\GeoLite2-City.mmdb --ml
```

Suivi en continu d'un fichier qui grandit (Ctrl+C pour arrêter) :

```powershell
python report.py --log data\SSH_2k.log --follow
```

| Option | Rôle | Défaut |
|---|---|---|
| `--log` | fichier de journaux (obligatoire) | aucun |
| `--output` | dossier de sortie | `output` |
| `--threshold` | N, échecs minimaux dans la fenêtre | 5 |
| `--window` | T, fenêtre glissante en minutes | 10 |
| `--users` | K, noms d'utilisateur distincts minimaux | 5 |
| `--min-failures` | échecs préalables pour la règle de compromission | 3 |
| `--year` | année supposée des journaux | 2015 |
| `--geoip` | base GeoLite2 hors ligne (.mmdb), active la géolocalisation | désactivé |
| `--ml` | ajoute IsolationForest et sa comparaison aux règles | désactivé |
| `--ml-contamination` | part attendue d'adresses atypiques, entre 0 et 0,5 | 0,1 |
| `--follow` | suit le fichier en continu (équivalent de `tail -f`) | désactivé |
| `--from-start` | avec `--follow`, relit d'abord le fichier depuis le début | désactivé |
| `--poll` | avec `--follow`, intervalle de lecture en secondes | 1 |
| `--retention` | avec `--follow`, historique conservé en minutes | 60 |

Sorties dans `output` : `rapport.md`, `alerts.json`, `top_ips.png`, `hourly_distribution.png`, `top_users.png`, et `countries.png` avec `--geoip`.

## Tests

```powershell
python -m pytest
```

## Organisation

| Fichier | Contenu |
|---|---|
| `models.py` | `EventType`, `LogEntry`, `Severity`, `Alert` |
| `log_parser.py` | `LogParser` (lecture par générateur, expressions régulières, compteurs) |
| `detectors.py` | `Detector` (abstraite), `BruteForceDetector`, `UserEnumerationDetector`, `CompromiseDetector` |
| `engine.py` | `DetectionEngine` |
| `analysis.py` | statistiques pandas |
| `charts.py` | graphiques matplotlib |
| `integrity.py` | empreinte SHA-256 par blocs |
| `geo.py` | géolocalisation par pays avec GeoLite2 hors ligne |
| `ml_detector.py` | `IsolationForestDetector` et comparaison aux règles |
| `follow.py` | suivi d'un fichier en croissance et `LiveMonitor` |
| `report.py` | ligne de commande et génération du rapport |
| `NOTE_ANALYSE_CRITIQUE.md` | note d'analyse critique |

## Choix de conception

- **Année.** Le format syslog ne la contient pas. L'année par défaut est 2015, modifiable avec `--year`. Si les mois reculent dans le fichier (décembre vers janvier), l'année est incrémentée.
- **Types d'événements.** Trois types imposés (échec utilisateur existant, échec utilisateur invalide, connexion réussie) et deux autres justifiés par les données : `INVALID_USER_ATTEMPT` (message sshd `Invalid user X from IP`, qui apparaît même quand la ligne d'échec manque) et `BREAK_IN_WARNING` (échec de résolution inverse, signal de reconnaissance).
- **Lignes répétées.** `message repeated N times` produit une entrée de poids N.
- **Fenêtre glissante.** `collections.deque` avec somme courante, coût linéaire. La fenêtre est inclusive : des événements espacés d'exactement T minutes comptent ensemble.
- **Une alerte par épisode.** Une rafale continue produit une seule alerte, pas une par événement.

## Audit de sécurité

`bandit_report.txt` : analyse du code source, aucun problème restant. `bandit_tests_report.txt` : analyse des tests avec la règle B101 désactivée (les assertions sont l'objet même de pytest).

Un premier passage avait relevé trois alertes B105 (mot de passe codé en dur supposé) sur des membres d'énumération dont le nom contenait `PASSWORD`. C'étaient des faux positifs : ces valeurs désignent des types d'événements, pas des secrets. Les membres ont été renommés (`FAILED_LOGIN`, `FAILED_LOGIN_INVALID_USER`, `ACCEPTED_LOGIN`) plutôt que de masquer l'alerte.

Le code n'utilise ni `eval`, ni `exec`, ni `subprocess`. Les arguments de ligne de commande sont validés (entiers positifs, année bornée, fichier existant).

## Bonus

- **Export JSON :** `output/alerts.json` (champ `ml_alerts` pour le détecteur statistique, champ `country` avec `--geoip`).
- **Géolocalisation :** `geo/GeoLite2-City.mmdb`, copie de GeoLite2 obtenue depuis le dépôt `wp-statistics/GeoLite2-City`. Ce produit inclut des données GeoLite2 créées par MaxMind, disponibles sur https://www.maxmind.com. Licence et conditions dans `geo/NOTICE`.
- **IsolationForest :** profil par adresse (échecs, noms distincts, part d'utilisateurs invalides, durée, débit), graine fixe pour la reproductibilité. Les règles servent de référence, faute de vérité terrain.
- **Suivi continu :** gère les lignes partielles et la rotation ou la troncature du fichier.

## Base de géolocalisation

Le fichier `geo/GeoLite2-City.mmdb` n'est pas versionné (environ 50 Mo, données tierces). Pour activer `--geoip`, télécharger la base depuis le dépôt `wp-statistics/GeoLite2-City` (archive `GeoLite2-City.mmdb.gz`), la décompresser dans le dossier `geo`, puis lancer avec `--geoip geo\GeoLite2-City.mmdb`.
