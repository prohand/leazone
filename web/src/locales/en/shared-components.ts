/* Components used on several pages (components/*), and the texts of lib/webauthn. */

export const sharedComponents: Record<string, string> = {
  // DHCP
  "Le serveur DHCP attend une étendue active": "The DHCP server is waiting for an active scope",
  "Il commence à écouter dès qu'une étendue est activée, en mode direct ou relais.":
    "It starts listening as soon as a scope is enabled, in direct or relay mode.",
  "Le serveur DHCP n'écoute pas": "The DHCP server is not listening",
  "Aucune interface n'a le DHCP activé ou le port est déjà utilisé.": "No interface has DHCP enabled, or the port is already in use.",
  "Retirer": "Remove",

  // module turned off
  "Le blocage des publicités et traqueurs": "Ad and tracker blocking",
  "La signature DNSSEC des zones": "DNSSEC signing of zones",
  "Module": "Module",
  "Impossible de lire l'état des modules": "Could not read the state of the modules",
  "Module désactivé": "Module disabled",
  "n'est pas activé sur ce serveur.": "is not enabled on this server.",
  "Vous pouvez l'activer sans redémarrage.": "You can enable it without a restart.",
  "Demandez à un administrateur de l'activer.": "Ask an administrator to enable it.",
  "Paramètres > Modules": "Settings > Modules",

  // recovery codes, secrets shown once
  "Leazone - codes de secours": "Leazone - recovery codes",
  "Créés le {d}": "Created on {d}",
  "Chaque code ne marche qu'une seule fois.": "Each code works only once.",
  "Codes de secours": "Recovery codes",
  "Gardez ces codes en lieu sûr. Ils permettent de vous connecter si vous perdez votre passkey ou votre téléphone. Chaque code ne marche qu'une fois. Ils ne seront plus affichés.":
    "Keep these codes in a safe place. They let you sign in if you lose your passkey or your phone. Each code works only once. They will not be shown again.",
  "Télécharger (.txt)": "Download (.txt)",
  "J'ai enregistré ces codes": "I have saved these codes",
  "Continuer": "Continue",
  "Copiez-le maintenant : il ne sera plus affiché.": "Copy it now: it will not be shown again.",
  "J'ai copié": "I have copied it",

  // restart
  "Redémarrage de Leazone…": "Restarting Leazone…",
  "Les nouveaux réglages s'appliquent. La page se recharge toute seule.": "The new settings are being applied. The page reloads by itself.",
  "Ouvrir": "Open",
  "C'est long : regardez les journaux du serveur": "This is taking a while: check the server logs",
  ", puis rechargez la page.": ", then reload the page.",

  // base components
  "Chargement": "Loading",
  "{l}. Flèches gauche et droite pour lire les valeurs.": "{l}. Left and right arrows read the values.",
  "Total": "Total",
  "Recherche": "Search",
  "Chercher une page ou une action": "Search for a page or an action",
  "Fermer": "Close",
  "Menu": "Menu",
  "Navigation principale.": "Main navigation.",
  "Afficher ou masquer le menu": "Show or hide the menu",
  "Aucune zone DNS. Créez d'abord une zone.": "No DNS zone. Create a zone first.",
  "zone supprimée": "deleted zone",

  // passkeys
  "Réponse WebAuthn invalide du serveur.": "Invalid WebAuthn answer from the server.",
  "appareil": "device",
}
