import { t } from "@/lib/i18n"

/** Result of a login at the identity provider (`?sso=` in the address), in plain words. The codes are in internal/auth/oidc.go. */
export function ssoMessage(code: string): string {
  switch (code) {
    case "off":
      return t("La connexion unique est désactivée, ou ses réglages viennent de changer. Réessayez.")
    case "expired":
      return t("Cette connexion a expiré ou a déjà servi. Recommencez.")
    case "browser":
      return t("La réponse du fournisseur ne correspond pas à ce navigateur. Recommencez, sans bloquer les cookies de ce site.")
    case "cancelled":
      return t("Connexion annulée ou refusée chez le fournisseur.")
    case "provider":
      return t("Le fournisseur d'identité a renvoyé une erreur. Prévenez votre administrateur si elle revient.")
    case "unreachable":
      return t("Le fournisseur d'identité ne répond pas. Réessayez, ou utilisez votre mot de passe.")
    case "client_refused":
      return t("Le fournisseur refuse Leazone : identifiant client ou secret incorrect. Prévenez votre administrateur.")
    case "bad_token":
      return t("La réponse du fournisseur n'a pas pu être vérifiée. Prévenez votre administrateur si cela se répète.")
    case "groups_overage":
      return t("Vous êtes dans trop de groupes : le fournisseur ne les a pas transmis. Prévenez votre administrateur.")
    case "not_linked":
      return t("Aucun compte Leazone n'est lié à cette identité. Connectez-vous avec votre mot de passe, puis liez-la dans « Mon compte ».")
    case "disabled":
      return t("Votre compte Leazone est désactivé.")
    case "no_access":
      return t("Vos groupes ne donnent pas accès à Leazone. Demandez l'accès à votre administrateur.")
    case "username_taken":
      return t("Un compte Leazone porte déjà ce nom. S'il est à vous, connectez-vous avec son mot de passe, puis liez-le dans « Mon compte ».")
    case "bad_username":
      return t("Votre nom d'utilisateur chez le fournisseur ne convient pas à Leazone. Demandez à votre administrateur de créer votre compte.")
    case "wrong_account":
      return t("Ce n'est pas l'identité liée à votre compte. Recommencez avec la bonne.")
    case "not_fresh":
      return t("Le fournisseur n'a pas prouvé que vous venez de vous reconnecter. Ajoutez une passkey ou une application TOTP, ou demandez un mot de passe à votre administrateur.")
    case "no_mfa":
      return t("Le fournisseur n'a pas demandé de second facteur. Recommencez en l'utilisant.")
    case "session_ended":
      return t("Votre session Leazone est terminée. Reconnectez-vous.")
    case "linked_elsewhere":
      return t("Cette identité est déjà liée à un autre compte Leazone.")
    case "already_linked":
      return t("Votre compte est déjà lié à une identité. Dissociez-la d'abord.")
    case "not_primary":
      return t("Ce nœud est en lecture seule : ouvrez l'interface sur le nœud primaire et recommencez.")
    case "rate_limited":
      return t("Trop de tentatives, réessayez plus tard.")
  }
  return t("La connexion a échoué. Réessayez.")
}

/** Tells the page that waits for a step-up that the window of the provider is done. */
const CHANNEL = "leazone-sso"

export function sendSsoDone(code: string) {
  const ch = new BroadcastChannel(CHANNEL)
  ch.postMessage(code)
  ch.close()
}

/** The message only says "look now": the server tells whether the identity is confirmed. */
export function onSsoDone(fn: (code: string) => void): () => void {
  const ch = new BroadcastChannel(CHANNEL)
  ch.onmessage = (e) => typeof e.data === "string" && fn(e.data)
  return () => ch.close()
}
