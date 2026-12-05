# Note d'analyse critique

Cette note porte sur l'exécution de l'outil sur `SSH_2k.log` (2000 lignes, du 10 décembre 06:55 à 11:04, soit un peu plus de quatre heures). Les chiffres cités proviennent du rapport généré et d'un balayage des seuils sur ce même fichier. La version complète du jeu de données n'a pas été utilisée : ils ne se généralisent pas tels quels.

## 1. Choix des seuils

Les valeurs par défaut sont N = 5 échecs, T = 10 minutes et K = 5 noms d'utilisateur distincts.

- **N = 5.** Un humain qui se trompe de mot de passe commet rarement plus de deux ou trois erreurs de suite, et sshd limite par défaut une connexion à 6 essais (MaxAuthTries). Cinq échecs d'une même adresse sortent donc de l'usage normal sans exiger un volume élevé.
- **T = 10 minutes.** La fenêtre est assez courte pour isoler une rafale, assez longue pour attraper les outils qui espacent leurs essais de quelques secondes. Le balayage montre que T compte peu sur ce fichier : à N = 5, passer de 10 à 60 minutes ne change pas le nombre d'alertes de force brute (12 dans les deux cas), et descendre à 1 minute donne 14 alertes pour les mêmes 11 adresses, parce que les rafales longues se découpent en plusieurs épisodes. Les attaques observées sont des rafales denses, pas des essais étalés.
- **K = 5.** À K = 3 on obtient 9 alertes d'énumération, à K = 5 on en a 4, à K = 10 on en a 3. Le palier entre 5 et 10 est faible, ce qui suggère que les vrais scanners dépassent largement 5 noms, alors que K = 3 ramène des adresses ordinaires qui ont simplement essayé root puis admin.
- **Sensibilité à N.** Avec T = 10 minutes, N = 3 donne 14 alertes sur 13 adresses, N = 5 en donne 12 sur 11, N = 10 en donne 7 sur 6 et N = 50 n'en garde que 2. Le choix de N est le principal levier entre bruit et couverture.

La sévérité dépend du volume (LOW sous 3N, MEDIUM jusqu'à 10N, HIGH au-delà). C'est un choix arbitraire, pensé pour trier le travail des analystes plutôt que pour mesurer un risque.

## 2. Faux positifs

- **Passerelle NAT ou proxy.** Plusieurs utilisateurs légitimes derrière une même adresse publique additionnent leurs fautes de frappe et franchissent N. C'est le cas typique cité dans l'énoncé. L'outil n'a aucun moyen de distinguer ce trafic d'une attaque faible.
- **Automatisation légitime.** Un script de supervision ou de déploiement dont la clé a expiré génère des échecs répétés réguliers.
- **Alertes LOW de ce jeu de données.** Cinq alertes ont entre 5 et 7 événements, par exemple 5.36.59.76 avec 6 échecs en 13 secondes, dont 5 viennent d'une seule ligne `message repeated 5 times`. Ce profil ressemble plus à une session qui épuise ses essais (un humain ou un client mal configuré) qu'à une campagne. Ces alertes sont les plus susceptibles d'être des faux positifs.
- **Énumération sans fenêtre.** La règle K s'applique sur toute la durée du fichier. Sur une période de plusieurs semaines, une adresse partagée ou réattribuée finit par accumuler K noms sans qu'il s'agisse d'une attaque.

## 3. Faux négatifs

- **Attaques lentes.** Onze des 23 adresses qui échouent n'ont que 1 à 3 échecs, donc aucune alerte. Certaines sont probablement des sondes ponctuelles, d'autres peuvent être des essais volontairement espacés. Un attaquant qui reste sous N par fenêtre passe inaperçu.
- **Attaque distribuée.** Un botnet où chaque adresse tente deux ou trois mots de passe n'atteint jamais le seuil par adresse. Aucune règle ne regroupe les échecs par nom d'utilisateur ou par sous-réseau.
- **Détection de compromission étroite.** La seule connexion réussie du fichier (utilisateur `fztu`, 119.137.62.142) n'est pas signalée, car cette adresse n'a aucun échec préalable. C'est le comportement voulu pour la règle, mais cela signifie que l'outil ne repère pas une compromission obtenue du premier coup (mot de passe volé, réutilisé ou faible et deviné à l'essai unique). La règle ne couvre pas non plus les échecs répartis sur plusieurs adresses suivis d'un succès depuis une autre.
- **Lignes ignorées.** 1281 lignes sur 2000 (64 %) ne sont pas reconnues : déconnexions, messages PAM, échecs de type `none`, etc. Une partie de ces lignes (par exemple les échecs PAM) double des événements déjà comptés, mais d'autres, comme `Failed none`, portent un signal que le parseur laisse de côté.

## 4. Limites de l'outil

- **Échantillon court.** Quatre heures de journaux ne permettent aucune conclusion sur un rythme journalier. La répartition horaire montre un pic à 10 h qui reflète surtout une rafale unique (183.62.140.253 produit 286 des 528 échecs).
- **Hypothèse sur l'année.** Le fichier ne la contient pas. J'ai retenu 2015 et géré le passage décembre vers janvier, mais l'année reste une convention. Elle n'a pas d'effet sur les durées calculées, sauf pour un 29 février.
- **Fuseau horaire.** Les dates sont naïves, à l'heure du serveur. Corréler avec d'autres sources demandera de connaître ce fuseau.
- **Mémoire.** La lecture est paresseuse, mais le moteur matérialise la liste des événements reconnus pour que chaque détecteur la parcoure, et pandas la recopie dans un DataFrame. La version complète du jeu de données n'étant pas fournie avec ce travail, je n'ai pas mesuré la consommation mémoire à cette échelle. Sur des fichiers de plusieurs gigaoctets il faudrait de toute façon un traitement en flux.
- **IPv4 seulement.** Les adresses IPv6 ne sont pas reconnues et seraient comptées comme lignes ignorées.
- **Contexte externe limité.** La géolocalisation donne un pays, sans réputation d'adresse : un proxy légitime et une machine hostile du même pays reçoivent le même traitement.

## 5. Pistes d'amélioration

1. Ajouter une liste blanche d'adresses (passerelles, supervision) pour supprimer les faux positifs connus.
2. Ajouter un détecteur par nom d'utilisateur et par sous-réseau pour les attaques distribuées.
3. Étendre la règle de compromission : succès après échecs sur le même compte, quelle que soit l'adresse, et succès depuis une adresse jamais vue sur un compte déjà ciblé.
4. Reconnaître les lignes `Failed none`, `Too many authentication failures` et les échecs PAM, avec déduplication pour ne pas compter deux fois la même tentative.
5. Passer en flux pour les très gros fichiers. Le mode de suivi existe mais garde un tampon d'une heure en mémoire et relance les détecteurs à chaque lot de lignes.
6. Évaluer le détecteur statistique sur un jeu annoté pour obtenir une vraie précision et un vrai rappel, au lieu d'un simple accord avec les règles.

## 6. Détecteur statistique, géolocalisation et suivi continu

**IsolationForest contre règles fixes (23 adresses profilées).** Le modèle signale 3 adresses (103.99.0.122, 187.141.143.180, 183.62.140.253), toutes aussi signalées par les règles : précision de 100 % et rappel de 27,3 % par rapport aux règles, soit 3 adresses sur 11. En prenant les 11 adresses au score d'anomalie le plus élevé, 6 recoupent les règles.

- **Ce que cela prouve.** Pas grand-chose sur la qualité absolue. Il n'y a pas de vérité terrain : les règles servent de référence sans être exactes, donc ces chiffres mesurent un accord.
- **Le rappel est borné par le paramètre.** La contamination fixe le nombre d'adresses signalées (10 % de 23 adresses, soit 3). Le rappel faible est en grande partie une conséquence de ce choix, pas un défaut du modèle.
- **Ce que le modèle trouve.** Les trois adresses les plus bruyantes, celles dont le volume et le débit sortent de l'ordinaire. Il ne remonte rien que les règles ignorent, ce qui est cohérent avec un jeu où les attaques sont des rafales massives.
- **Ce qu'il manque.** Huit adresses signalées par les règles, de 5 à 26 échecs, ne sont pas assez rares dans ce jeu pour être isolées. Le modèle ne sait pas qu'une rafale de 5 échecs en 30 secondes est suspecte, il sait seulement qu'elle est banale par rapport au reste.
- **Limites.** Avec 23 profils, l'entraînement repose sur très peu de points : un autre jeu de données, une autre graine ou une autre contamination pourraient donner d'autres adresses (je n'ai testé que la graine 42 et la contamination 0,1). L'avantage attendu du modèle (détecter des profils inhabituels sans règle écrite) ne se voit qu'à plus grande échelle.

**Géolocalisation.** La Chine concentre 346 des 528 échecs (65,5 %), devant le Mexique (80) et le Viêt Nam (53). Ce résultat est dominé par une seule adresse chinoise (286 échecs). La précision est celle du pays seulement, la base est une copie de GeoLite2 diffusée par un tiers, et l'origine d'une adresse n'est pas celle de l'attaquant (machines compromises, services loués). Il serait faux d'en déduire une règle de blocage par pays sans autre élément.

**Suivi continu.** Le mode `--follow` relit les nouvelles lignes, conserve un tampon d'historique (60 minutes par défaut), relance les détecteurs sur ce tampon et n'affiche une alerte qu'une fois, ou de nouveau si sa sévérité augmente. Les limites sont les suivantes : la règle d'énumération ne voit que le tampon et non tout l'historique, les alertes ne survivent pas à un redémarrage, et relancer les détecteurs à chaque lot a un coût qui croît avec la taille du tampon.
