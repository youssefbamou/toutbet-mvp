# Atelier 4 — Identités, supervision et résilience

**Projet :** ToutBet' — **Membre :** Youssef Bamou — **Dépôt :** https://github.com/youssefbamou/toutbet-mvp

## 1. Gestion des identités et des privilèges

### Matrice des droits

Quatre rôles interviennent sur ToutBet'. L'agent IA est traité comme un membre de l'équipe, soumis au **moindre privilège**.

| Action | Développeur | Lead dev | DevSecOps | Agent IA |
|---|---|---|---|---|
| Pousser sur une branche | Oui | Oui | Oui | Oui, dépôt toutbet-mvp uniquement |
| Fusionner sur main | Non | Oui, après revue (jamais son propre code) | Non | Non |
| Modifier la CI (`.github/workflows`) | Non | Oui, avec revue | Oui | Non (refus 403 constaté) |
| Gérer les secrets | Non | Non | Oui | Non |
| Déployer en production | Non | Non | Oui, après approbation | Non |
| Lire les logs de production | Non | Oui, données masquées | Oui | Non |
| Administrer Semgrep / GitHub | Non | Non | Oui | Non |

Comptes : 2FA obligatoire sur GitHub et Semgrep, aucun compte partagé, jetons personnels à durée limitée et limités à un dépôt.

### Workflow d'approbation des déploiements

<!-- img: deploy.png | Du pull request à la production : CI obligatoire, revue par un autre lead, approbation DevSecOps -->

1. Le développeur (ou l'agent IA) ouvre une pull request.
2. La CI de l'atelier 3 doit être verte : tests E2E, ruff, DAST/fuzzing, pip-audit, Semgrep.
3. Un lead dev **qui n'est pas l'auteur** relit et approuve (séparation des tâches).
4. Fusion sur `main` (branche protégée), puis déploiement automatique en staging.
5. Le DevSecOps approuve le passage en production (GitHub Environment « production » avec relecteur requis).
6. Supervision après déploiement ; en cas d'alerte critique, retour à la version précédente.

### Checklist de révocation en moins de 5 minutes

Lors du départ d'un membre (ou d'une compromission de compte) :

| Minute | Action |
|---|---|
| 0–1 | Retirer le membre de l'organisation GitHub et de Semgrep AppSec Platform |
| 1–2 | Révoquer ses jetons personnels, clés SSH et clés de déploiement ; déconnecter ses connecteurs (MCP, applications OAuth) |
| 2–3 | Faire tourner les secrets qu'il connaissait (`SECRET_KEY`, secret des webhooks chez le prestataire) |
| 3–4 | Invalider ses sessions (le changement de `SECRET_KEY` invalide toutes les sessions signées) ; retirer ses accès hébergeur et logs |
| 4–5 | Vérifier le journal d'audit GitHub (dernières actions) et consigner la révocation |

## 2. Supervision et logs

### Règles d'alerte

| Nom | Condition | Sévérité | Réponse |
|---|---|---|---|
| Intégrité du grand livre | La vérification de la chaîne HMAC du ledger échoue | Critique | Gel des retraits, astreinte immédiate |
| Faux dépôt | Au moins 1 webhook de paiement avec signature invalide | Critique | Blocage de l'IP, analyse |
| Échecs de paiement | 3 échecs consécutifs sur le même compte | Haute | Blocage temporaire du compte, vérification |
| Force brute | 50 échecs de connexion depuis une même IP en 5 minutes | Haute | Blocage de l'IP par le reverse proxy |
| Erreurs serveur | Plus de 2 % de réponses 5xx sur 5 minutes | Haute | Astreinte, éventuel rollback |
| Base saturée | Plus de 1 % de réponses 503 sur 5 minutes | Moyenne | Analyse de charge, mode dégradé |
| Retrait inhabituel | Retrait supérieur à 10 fois la moyenne du compte | Moyenne | Vérification manuelle avant paiement |

### Logs à croiser pour une investigation

| Source | Ce qu'elle apporte |
|---|---|
| Reverse proxy / WAF | IP, URL, code HTTP, horodatage, volume |
| Authentification | Connexions réussies et échouées, création de session |
| Audit applicatif | Mises, retraits, résolutions de paris, contestations (avec `request_id`) |
| Prestataire de paiement | Webhooks reçus, montants, statut |
| Infrastructure | Redémarrages, déploiements, erreurs de base |

Tous les logs portent le même `request_id` et des horloges synchronisées (NTP), ce qui permet de suivre une requête de bout en bout.

### Masquage des données sensibles (PCI-DSS / RGPD)

ToutBet' ne stocke aucune carte : les cartes et IBAN restent chez le prestataire de paiement. Par sécurité, un filtre (`toutbet/logsafe.py`) est installé sur tous les logs et masque **avant écriture** :

- tout numéro de carte (13 à 19 chiffres validés par l'algorithme de Luhn), remplacé par `[CARTE MASQUÉE ****1234]` ;
- les valeurs des champs mot de passe, secret, jeton, CVV ;
- les en-têtes `Authorization: Bearer` et `X-Signature`.

Ce filtre est testé (`tests/test_ops.py`) : un log contenant une vraie carte de test, un mot de passe ou un jeton ne laisse rien passer.

Durée de conservation (RGPD) : logs techniques 6 mois, audit financier selon les obligations légales ; accès aux logs de production réservé au lead dev et au DevSecOps.

## 3. Chaos engineering et résilience

### Fiche d'expérience : base de données bloquée sous la charge

| Étape | Contenu |
|---|---|
| Hypothèse | Si la base est verrouillée pendant 500 paris simultanés, aucune mise n'est perdue et aucun compte n'est débité à tort |
| Expérience | Test de charge Locust avec 500 utilisateurs, et un verrou d'écriture tenu sur la base SQLite pendant le test |
| Résultat attendu | L'API répond 503 avec `Retry-After` en moins de 5 secondes, 0 erreur 500, l'argent total est conservé |
| Résultat observé (atelier 2) | 0 % d'échecs après correction ; 17 réponses 503 contrôlées, sans débit ; test automatisé de 503 sous verrou |
| Plan de repli | Libérer le verrou, passer en mode lecture seule (consulter, retirer), revenir à la version précédente |
| Condition d'arrêt | Une seule incohérence financière, ou plus de 1 % des mises en erreur pendant 2 minutes |

### Autres expériences prévues

| Panne simulée | Comportement attendu |
|---|---|
| API de paiement lente (10 s) | Timeout côté ToutBet', mise non validée, aucun débit, message clair à l'utilisateur |
| Création de paris en panne | Interrupteur `TOUTBET_BET_CREATION_ENABLED=0` : la création répond 503, mais consulter, miser et retirer continuent (testé) |
| Perte d'un webhook | Le paiement reste « en attente » ; rapprochement avec le prestataire et rejeu idempotent |

### Mode dégradé

Le principe est de **couper la fonctionnalité en panne, pas toute l'application**. L'interrupteur de création de paris est une variable d'environnement : le DevSecOps peut l'activer sans redéploiement de code, et le comportement est couvert par un test automatisé.
