# Rapport d'analyse des journaux SSH

- Fichier analysé : `SSH_2k.log`
- Empreinte SHA-256 : `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`
- Date d'analyse : 2026-12-05 22:31:58 UTC

## 1. Résumé chiffré

| Indicateur | Valeur |
|---|---|
| Lignes lues | 2000 |
| Lignes reconnues | 719 |
| Lignes ignorées | 1281 |
| Période couverte | 2015-12-10 06:55:46 au 2015-12-10 11:04:45 |
| Échecs d'authentification | 528 |
| Part des échecs sur utilisateurs invalides | 25,6 % |
| Connexions réussies | 1 |
| Adresses IP distinctes | 25 |
| Adresses IP ayant échoué | 23 |
| Alertes générées par les règles | 16 |

## 2. Méthode et paramètres

Le format syslog ne contient pas l'année. Hypothèse retenue : 2015, modifiable avec `--year`. Un passage de décembre à janvier dans le fichier incrémente automatiquement l'année.

| Paramètre | Valeur |
|---|---|
| Seuil N (échecs par fenêtre) | 5 |
| Fenêtre glissante T | 10 min |
| Noms d'utilisateur distincts K | 5 |
| Échecs préalables pour la règle de compromission | 3 |
| Géolocalisation | activée |
| Détecteur statistique | activé |

Événements reconnus par le parseur :

| Type d'événement | Lignes |
|---|---|
| Échec de mot de passe, utilisateur existant | 385 |
| Échec de mot de passe, utilisateur invalide | 135 |
| Connexion réussie | 1 |
| Tentative avec utilisateur invalide (message sshd) | 113 |
| Avertissement de résolution inverse (POSSIBLE BREAK-IN) | 85 |

Une ligne `message repeated N times` compte pour N événements supplémentaires. Les autres lignes sshd (déconnexions, messages PAM, etc.) sont ignorées et comptabilisées.

## 3. Alertes classées par sévérité

### CRITICAL (0)

Aucune alerte.

### HIGH (4)

| Règle | Adresse IP | Événements | Début | Fin | Description |
|---|---|---|---|---|---|
| USER_ENUMERATION | 103.99.0.122 | 46 | 2015-12-10 09:11:20 | 2015-12-10 11:04:45 | 19 noms d'utilisateur distincts essayés (par exemple : 1234, Management, PlcmSpIp, admin, anonymous) |
| BRUTE_FORCE | 187.141.143.180 | 80 | 2015-12-10 09:12:48 | 2015-12-10 09:20:02 | 80 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |
| USER_ENUMERATION | 187.141.143.180 | 80 | 2015-12-10 09:12:48 | 2015-12-10 09:20:02 | 28 noms d'utilisateur distincts essayés (par exemple : abc, bssh, butter, cyrus, deploy) |
| BRUTE_FORCE | 183.62.140.253 | 286 | 2015-12-10 10:54:29 | 2015-12-10 11:04:43 | 286 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |

### MEDIUM (7)

| Règle | Adresse IP | Événements | Début | Fin | Description |
|---|---|---|---|---|---|
| BRUTE_FORCE | 112.95.230.3 | 26 | 2015-12-10 07:27:52 | 2015-12-10 07:28:51 | 26 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |
| USER_ENUMERATION | 5.188.10.180 | 18 | 2015-12-10 08:24:32 | 2015-12-10 08:26:24 | 7 noms d'utilisateur distincts essayés (par exemple :  0101, 0, 1234, admin, default) |
| BRUTE_FORCE | 5.188.10.180 | 18 | 2015-12-10 08:24:35 | 2015-12-10 08:26:24 | 18 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |
| BRUTE_FORCE | 185.190.58.151 | 17 | 2015-12-10 09:07:58 | 2015-12-10 09:12:59 | 17 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |
| BRUTE_FORCE | 103.99.0.122 | 30 | 2015-12-10 09:11:21 | 2015-12-10 09:12:44 | 30 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |
| USER_ENUMERATION | 183.62.140.253 | 286 | 2015-12-10 10:54:27 | 2015-12-10 11:04:43 | 10 noms d'utilisateur distincts essayés (par exemple : 123, 123456, boot, dff, git) |
| BRUTE_FORCE | 103.99.0.122 | 16 | 2015-12-10 11:03:39 | 2015-12-10 11:04:45 | 16 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |

### LOW (5)

| Règle | Adresse IP | Événements | Début | Fin | Description |
|---|---|---|---|---|---|
| BRUTE_FORCE | 5.36.59.76 | 6 | 2015-12-10 07:13:43 | 2015-12-10 07:13:56 | 6 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |
| BRUTE_FORCE | 123.235.32.19 | 7 | 2015-12-10 07:32:27 | 2015-12-10 07:34:23 | 7 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |
| BRUTE_FORCE | 106.5.5.195 | 6 | 2015-12-10 08:39:49 | 2015-12-10 08:39:59 | 6 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |
| BRUTE_FORCE | 60.2.12.12 | 5 | 2015-12-10 10:04:54 | 2015-12-10 10:05:22 | 5 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |
| BRUTE_FORCE | 119.4.203.64 | 6 | 2015-12-10 10:14:01 | 2015-12-10 10:14:13 | 6 échecs d'authentification, au moins 5 dans une fenêtre de 10 min |

## 4. Analyse statistique

### Adresses IP les plus actives

| Rang | Adresse IP | Pays | Échecs |
|---|---|---|---|
| 1 | 183.62.140.253 | Chine (CN) | 286 |
| 2 | 187.141.143.180 | Mexique (MX) | 80 |
| 3 | 103.99.0.122 | Viêt Nam (VN) | 46 |
| 4 | 112.95.230.3 | Chine (CN) | 26 |
| 5 | 5.188.10.180 | Russie (RU) | 18 |
| 6 | 185.190.58.151 | Singapour (SG) | 17 |
| 7 | 123.235.32.19 | Chine (CN) | 7 |
| 8 | 106.5.5.195 | Chine (CN) | 6 |
| 9 | 119.4.203.64 | Chine (CN) | 6 |
| 10 | 5.36.59.76 | Oman (OM) | 6 |

Ces dix adresses représentent 94,3 % de l'ensemble des échecs.

### Répartition horaire

Heure la plus active : 10 h, avec 171 échecs (heure du serveur).

### Noms d'utilisateur les plus ciblés

| Rang | Nom d'utilisateur | Échecs |
|---|---|---|
| 1 | root | 378 |
| 2 | admin | 44 |
| 3 | oracle | 6 |
| 4 | support | 6 |
| 5 | test | 5 |
| 6 | uucp | 5 |
| 7 | user | 4 |
| 8 | 1234 | 3 |
| 9 | ftp | 3 |
| 10 | git | 3 |

### Utilisateurs invalides

135 échecs sur 528 concernent un utilisateur inexistant, soit 25,6 %.

## 5. Géolocalisation

Pays d'origine des adresses ayant échoué, d'après la base GeoLite2 hors ligne. Une adresse n'indique pas l'auteur : les attaquants passent souvent par des machines compromises ou des services loués dans d'autres pays.

| Rang | Pays | Échecs |
|---|---|---|
| 1 | Chine (CN) | 346 |
| 2 | Mexique (MX) | 80 |
| 3 | Viêt Nam (VN) | 53 |
| 4 | Russie (RU) | 19 |
| 5 | Singapour (SG) | 17 |
| 6 | Oman (OM) | 6 |
| 7 | États-Unis (US) | 4 |
| 8 | France (FR) | 2 |
| 9 | Brésil (BR) | 1 |

Ce produit inclut des données GeoLite2 créées par MaxMind, disponibles sur https://www.maxmind.com.

## 6. Détecteur statistique (IsolationForest) et comparaison aux règles

Le détecteur statistique est un IsolationForest (scikit-learn, 200 arbres, graine 42) entraîné sans étiquette sur un profil par adresse IP. Les variables sont failures, distinct_users, invalid_ratio, duration_seconds, rate_per_minute, passées par log(1 + x). La contamination attendue est de 0,1.

Il n'existe pas de vérité terrain dans ce jeu de données. Les règles fixes servent donc de référence de comparaison, ce qui ne les rend pas exactes : précision et rappel mesurent l'accord avec les règles, pas la justesse.

| Mesure | Valeur |
|---|---|
| Adresses profilées | 23 |
| Adresses signalées par les règles | 11 |
| Adresses signalées par IsolationForest | 3 |
| Adresses signalées par les deux | 3 |
| Précision par rapport aux règles | 100,0 % |
| Rappel par rapport aux règles | 27,3 % |
| Indice de Jaccard | 27,3 % |
| Recoupement des 11 adresses au score le plus élevé avec les règles | 6 sur 11 |

### Alertes du détecteur statistique

| Règle | Adresse IP | Événements | Début | Fin | Description |
|---|---|---|---|---|---|
| ANOMALY_ISOLATION_FOREST | 103.99.0.122 | 46 | 2015-12-10 09:11:21 | 2015-12-10 11:04:45 | profil atypique (score 0,623) : 46 échecs, 19 noms d'utilisateur, 0,4 échecs par minute |
| ANOMALY_ISOLATION_FOREST | 187.141.143.180 | 80 | 2015-12-10 09:12:48 | 2015-12-10 09:20:02 | profil atypique (score 0,618) : 80 échecs, 28 noms d'utilisateur, 11,1 échecs par minute |
| ANOMALY_ISOLATION_FOREST | 183.62.140.253 | 286 | 2015-12-10 10:54:29 | 2015-12-10 11:04:43 | profil atypique (score 0,654) : 286 échecs, 10 noms d'utilisateur, 27,9 échecs par minute |

### Signalées par les règles seulement

| Adresse IP | Pays | Échecs |
|---|---|---|
| 112.95.230.3 | Chine (CN) | 26 |
| 5.188.10.180 | Russie (RU) | 18 |
| 185.190.58.151 | Singapour (SG) | 17 |
| 123.235.32.19 | Chine (CN) | 7 |
| 106.5.5.195 | Chine (CN) | 6 |
| 119.4.203.64 | Chine (CN) | 6 |
| 5.36.59.76 | Oman (OM) | 6 |
| 60.2.12.12 | Chine (CN) | 5 |

### Signalées par IsolationForest seulement

Aucune.

Les règles détectent ce qu'on leur a décrit, avec des seuils lisibles et explicables. Le modèle ne connaît que la rareté relative d'un profil : il peut remonter une adresse inhabituelle mais bénigne, et laisser passer une attaque banale si elle est fréquente dans le jeu. Sur un échantillon de quelques dizaines d'adresses, ses résultats restent indicatifs.

## 7. Graphiques

![Top 10 des adresses IP](top_ips.png)

![Répartition horaire](hourly_distribution.png)

![Utilisateurs les plus ciblés](top_users.png)

![Pays d'origine](countries.png)

## 8. Recommandations de remédiation

### 1. Remplacer le mot de passe par une authentification par clé

Les 528 échecs observés sont tous des essais de mot de passe, ce que cible précisément une attaque par dictionnaire. Avec `PasswordAuthentication no` dans `sshd_config`, ces essais ne peuvent plus aboutir, quelle que soit leur volumétrie. Le journal contient 1 connexion réussie par mot de passe : tant que ce mode reste ouvert, il suffit à un attaquant de deviner ou de voler un secret pour entrer. Aucune n'est précédée d'une rafale d'échecs depuis la même adresse.

### 2. Désactiver la connexion directe du compte root

Le compte root concentre 71,6 % des échecs. C'est un nom que tout attaquant connaît d'avance. Avec `PermitRootLogin no`, l'administration passe par un compte nominatif puis `sudo`, ce qui oblige l'attaquant à deviner à la fois un nom d'utilisateur et son secret, et rend chaque action attribuable.

### 3. Bloquer automatiquement les adresses répétitives

11 adresses distinctes ont déclenché la règle de force brute, et les 10 adresses les plus actives produisent 94,3 % des échecs. Un bannissement temporaire par fail2ban ou par une règle de limitation de débit du pare-feu, après 5 échecs en 10 minutes, supprimerait l'essentiel de ce trafic. Restreindre l'accès SSH à un VPN ou à des plages d'adresses connues réduirait encore la surface exposée.

## 9. Limites

Les seuils, les faux positifs (par exemple une passerelle NAT) et les faux négatifs (attaques lentes ou distribuées) sont discutés dans NOTE_ANALYSE_CRITIQUE.md.
