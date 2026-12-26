/* My account, first start (pages/setup*) and forced second factor. */

export const accountPages: Record<string, string> = {
  // my account
  "Profil": "Profile",
  "Passkey": "Passkey",
  "Passkeys": "Passkeys",
  "Codes de secours": "Recovery codes",
  "Sessions": "Sessions",
  "Jetons d'API": "API tokens",
  "Profil, méthodes de connexion, sessions et jetons d'API.": "Profile, sign-in methods, sessions and API tokens.",

  // passkeys
  "Passkey ajoutée.": "Passkey added.",
  "Passkey supprimée.": "Passkey deleted.",
  "Ajouter une passkey": "Add a passkey",
  "Une passkey remplace le mot de passe : empreinte, visage, code de l'appareil ou clé de sécurité.":
    "A passkey replaces the password: fingerprint, face, device code or security key.",
  "Mes passkeys": "My passkeys",
  "Aucune passkey": "No passkey",
  "Ajoutez-en une ci-dessus.": "Add one above.",
  "Synchronisée": "Synced",
  "Copiée dans un gestionnaire de mots de passe ou un compte cloud.": "Copied to a password manager or a cloud account.",
  "Créée le {d} · Dernière utilisation : {r}": "Created on {d} · Last used: {r}",
  "Renommer": "Rename",
  "Supprimer cette passkey ?": "Delete this passkey?",
  "« {name} » ne pourra plus servir à vous connecter.": "You will no longer be able to sign in with \"{name}\".",
  "Passkey renommée.": "Passkey renamed.",
  "Renommer la passkey": "Rename the passkey",

  // profile and password
  "Informations de votre compte.": "Information about your account.",
  "Rôle": "Role",
  "Créé le": "Created on",
  "Mot de passe modifié.": "Password changed.",
  "Mot de passe actuel incorrect.": "Wrong current password.",
  "Le nouveau mot de passe doit faire au moins 12 caractères.": "The new password must have at least 12 characters.",
  "Les deux mots de passe ne sont pas identiques.": "The two passwords are not the same.",
  "Changer le mot de passe": "Change the password",
  "Au moins 12 caractères. Une phrase facile à retenir est une bonne idée.":
    "At least 12 characters. A sentence that is easy to remember is a good idea.",
  "Mot de passe actuel": "Current password",
  "Nouveau mot de passe": "New password",
  "Confirmer le nouveau mot de passe": "Confirm the new password",

  // recovery codes
  "À utiliser si vous perdez votre passkey ou votre téléphone. Chaque code ne marche qu'une fois.":
    "Use them if you lose your passkey or your phone. Each code works only once.",
  "Il vous reste peu de codes. Générez-en de nouveaux.": "You have few codes left. Generate new ones.",
  "Générer de nouveaux codes": "Generate new codes",
  "Générer de nouveaux codes ?": "Generate new codes?",
  "Les anciens codes ne marcheront plus.": "The old codes will no longer work.",
  "Générer": "Generate",

  // sessions
  "Session fermée.": "Session closed.",
  "Sessions ouvertes": "Open sessions",
  "Fermez les sessions que vous ne reconnaissez pas.": "Close the sessions you do not recognise.",
  "Appareil": "Device",
  "Ouverte le": "Opened on",
  "Dernière activité": "Last activity",
  "Expire le": "Expires on",
  "Cette session": "This session",
  "Fermer": "Close",
  "Fermer cette session ?": "Close this session?",
  "L'appareil « {name} » ({ip}) sera déconnecté.": "The device \"{name}\" ({ip}) will be signed out.",
  "Fermer la session": "Close the session",

  "Fermer toutes mes autres sessions": "Close all my other sessions",
  "Vos autres sessions sont fermées.": "Your other sessions are closed.",
  "Fermer toutes vos autres sessions ?": "Close all your other sessions?",
  "Tous vos autres appareils seront déconnectés. Vos jetons d'API continuent de marcher.": "All your other devices will be signed out. Your API tokens keep working.",
  "Fermer les sessions": "Close the sessions",

  // open access of every account (users page)
  "Accès retiré.": "Access removed.",
  "Compte": "Account",
  "Jetons d'API de tous les comptes": "API tokens of every account",
  "Sessions ouvertes de tous les comptes": "Open sessions of every account",
  "Rechercher un jeton…": "Search for a token…",
  "Rechercher une session…": "Search for a session…",
  "Aucune session.": "No session.",
  "{user} sera déconnecté de « {name} ». Pour empêcher une nouvelle connexion, désactivez le compte.":
    "{user} will be signed out of \"{name}\". To prevent a new login, disable the account.",

  // API tokens
  "Depuis :": "From:",
  "Noms :": "Names:",
  "Types :": "Types:",
  "Adresses autorisées (facultatif)": "Allowed addresses (optional)",
  "IP ou réseaux d'où le jeton peut servir. Vide : partout.": "IPs or networks the token may be used from. Empty: anywhere.",
  "Noms modifiables": "Names it may change",
  "Types modifiables": "Types it may change",
  "Séparés par des virgules, * remplace n'importe quels caractères. Vide : tous.": "Separated by commas, * stands for any characters. Empty: all.",
  "Lecture": "Read",
  "Lecture et écriture": "Read and write",
  "Jeton révoqué.": "Token revoked.",
  "Créer un jeton": "Create a token",
  "Aucun jeton": "No token",
  "Créez un jeton pour utiliser l'API depuis un script.": "Create a token to use the API from a script.",
  "Préfixe": "Prefix",
  "Droits": "Access",
  "Dernière utilisation": "Last used",
  "Expire : {d}": "Expires: {d}",
  "Expiré": "Expired",
  "Zones :": "Zones:",
  "Jamais": "Never",
  "Révoquer": "Revoke",
  "Jeton créé": "Token created",
  "Utilisez-le dans l'en-tête Authorization: Bearer de vos scripts.": "Use it in the Authorization: Bearer header of your scripts.",
  "Révoquer ce jeton ?": "Revoke this token?",
  "Les scripts qui utilisent « {name} » ne pourront plus accéder à l'API.": "Scripts that use \"{name}\" will no longer have access to the API.",
  "Créer un jeton d'API": "Create an API token",
  "Le jeton ne sera affiché qu'une seule fois.": "The token will be shown only once.",
  "Ex. : sauvegarde nocturne": "E.g. nightly backup",
  "Date d'expiration (facultatif)": "Expiry date (optional)",
  "Laissez vide pour un jeton sans expiration.": "Leave empty for a token that never expires.",
  "Limiter à certaines zones DNS": "Limit to some DNS zones",
  "Le jeton ne pourra que lire et modifier les enregistrements de ces zones (ex. : cert-manager, external-dns). Tout le reste lui sera refusé.":
    "The token will only be able to read and change the records of these zones (e.g. cert-manager, external-dns). Everything else will be refused.",
  "Créer": "Create",

  // TOTP
  "TOTP désactivé.": "TOTP disabled.",
  "TOTP activé.": "TOTP enabled.",
  "Application TOTP": "TOTP app",
  "Désactivé": "Disabled",
  "Un code à 6 chiffres donné par une application (Aegis, Google Authenticator, 1Password…).":
    "A 6-digit code given by an app (Aegis, Google Authenticator, 1Password…).",
  "Désactiver le TOTP": "Disable TOTP",
  "Configurer": "Set up",
  "Désactiver le TOTP ?": "Disable TOTP?",
  "Vous ne pourrez plus utiliser l'application pour vous connecter. Gardez au moins une autre méthode (passkey).":
    "You will no longer be able to use the app to sign in. Keep at least one other method (passkey).",
  "Désactiver": "Disable",

  // first start
  "Ce serveur rejoint le cluster, puis récupère la configuration du premier nœud.":
    "This server is joining the cluster, then it gets the configuration of the first node.",
  "Synchronisation…": "Syncing…",
  "Ce serveur est dans un cluster. Il attend la configuration et les comptes du premier nœud.":
    "This server is in a cluster. It is waiting for the configuration and the accounts of the first node.",
  "En attente du premier nœud…": "Waiting for the first node…",
  "Au moins 12 caractères.": "At least 12 characters.",
  "Les deux mots de passe sont différents.": "The two passwords are different.",
  "Bienvenue dans Leazone": "Welcome to Leazone",
  "Premier démarrage : créez le compte administrateur, ou ajoutez ce serveur à un cluster.":
    "First start: create the administrator account, or add this server to a cluster.",
  "Code d'installation": "Setup code",
  "Nouveau serveur": "New server",
  "Rejoindre un cluster": "Join a cluster",
  "Confirmer le mot de passe": "Confirm the password",
  "Ensuite, Leazone vous demandera d'ajouter une passkey ou une application TOTP (double authentification).":
    "Leazone will then ask you to add a passkey or a TOTP app (two-factor authentication).",
  "Créer le compte administrateur": "Create the administrator account",
  "Code d'adhésion": "Join code",
  "Nom de ce nœud": "Name of this node",
  "Facultatif. Par défaut : le nom de l'hôte.": "Optional. Default: the host name.",
  "Rejoindre le cluster": "Join the cluster",

  // forced second factor
  "Protégez votre compte": "Protect your account",
  "La double vérification (MFA) est obligatoire sur ce serveur. Même si quelqu'un trouve votre mot de passe, il ne pourra pas se connecter sans votre passkey ou votre téléphone. Choisissez une méthode pour continuer.":
    "Two-step verification (MFA) is required on this server. Even if someone finds your password, they cannot sign in without your passkey or your phone. Choose a method to continue.",
  "Empreinte, visage, code de l'appareil ou clé de sécurité.": "Fingerprint, face, device code or security key.",
  "Indisponible ici": "Not available here",
  "Conseillé": "Recommended",
  "Un code à 6 chiffres qui change toutes les 30 secondes.": "A 6-digit code that changes every 30 seconds.",
  "Donnez un nom à cette passkey pour la reconnaître plus tard, puis suivez les instructions de votre navigateur.":
    "Give this passkey a name to recognise it later, then follow the instructions of your browser.",
  "Configurer une application TOTP": "Set up a TOTP app",
}
