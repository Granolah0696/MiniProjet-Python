from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd

BAR_COLOR = "#2b6cb0"
DPI = 150


def _finish(fig, path: Path) -> Path:
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)
    return path


def plot_top_ips(top_ips: pd.Series, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(9, 5))
    labels = list(top_ips.index)
    bars = ax.bar(range(len(labels)), top_ips.to_numpy(), color=BAR_COLOR)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=45, ha="right")
    ax.bar_label(bars, padding=2)
    ax.set_title("Top 10 des adresses IP par nombre d'échecs d'authentification")
    ax.set_xlabel("Adresse IP source")
    ax.set_ylabel("Échecs d'authentification (nombre d'événements)")
    return _finish(fig, path)


def plot_hourly(hourly: pd.Series, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(hourly.index, hourly.to_numpy(), color=BAR_COLOR)
    ax.set_xticks(range(0, 24))
    ax.set_title("Répartition horaire des échecs d'authentification")
    ax.set_xlabel("Heure de la journée (0 à 23, heure du serveur)")
    ax.set_ylabel("Échecs d'authentification (nombre d'événements)")
    return _finish(fig, path)


def plot_top_users(top_users: pd.Series, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(9, 5))
    labels = list(top_users.index)[::-1]
    values = top_users.to_numpy()[::-1]
    bars = ax.barh(range(len(labels)), values, color=BAR_COLOR)
    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels(labels)
    ax.bar_label(bars, padding=2)
    ax.set_title("Noms d'utilisateur les plus ciblés")
    ax.set_xlabel("Échecs d'authentification (nombre d'événements)")
    ax.set_ylabel("Nom d'utilisateur")
    return _finish(fig, path)


def plot_countries(countries: pd.Series, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(9, 5))
    labels = list(countries.index)[::-1]
    values = countries.to_numpy()[::-1]
    bars = ax.barh(range(len(labels)), values, color=BAR_COLOR)
    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels(labels)
    ax.bar_label(bars, padding=2)
    ax.set_title("Pays d'origine des échecs d'authentification")
    ax.set_xlabel("Échecs d'authentification (nombre d'événements)")
    ax.set_ylabel("Pays (d'après GeoLite2)")
    return _finish(fig, path)
