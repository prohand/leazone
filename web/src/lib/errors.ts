import { toast } from "sonner"
import { ApiError, isOriginRefused, ProblemType } from "@/api/client"
import { t } from "@/lib/i18n"

/**
 * Human readable French message for any error thrown by the API layer or
 * WebAuthn. Server messages are already capitalized by the API client.
 */
export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    switch (err.type) {
      case ProblemType.rateLimited:
        return err.retryAfter
          ? t("Trop de tentatives, réessayez dans {n} s.", { n: err.retryAfter })
          : t("Trop de tentatives, réessayez plus tard.")
      case ProblemType.stepUpRequired:
        return t("Action annulée : confirmation d'identité requise.")
      case ProblemType.forbidden:
        return err.detail || t("Vous n'avez pas le droit de faire cette action.")
      case ProblemType.unauthenticated:
        return err.detail || t("Session expirée. Reconnectez-vous.")
      case ProblemType.badCredentials:
        return err.detail || t("Code ou identifiants incorrects.")
      case ProblemType.csrf:
        // Refused origin (proxy or address problem): the server explains it.
        if (isOriginRefused(err)) return err.detail || t("Origine de la requête refusée.")
        return t("Session expirée. Rechargez la page.")
      case ProblemType.notFound:
        return err.detail || t("Élément introuvable.")
      case ProblemType.conflict:
        return err.detail || t("Conflit : l'élément existe déjà ou a changé.")
      case ProblemType.notPrimary:
        return err.detail || t("Ce nœud est secondaire : modifiez la configuration sur le primaire.")
      case ProblemType.readOnly:
        return err.detail || t("Configuration en lecture seule pour le moment.")
      case ProblemType.validation: {
        // The detail is generic ("Vérifiez les champs."): the field messages say what is wrong.
        const fields = fieldMessages(err.errors)
        return fields || err.detail || t("Certaines valeurs ne sont pas valides.")
      }
    }
    return err.detail || err.title || t("Erreur {n}", { n: err.status })
  }
  if (err instanceof DOMException || (err instanceof Error && err.name === "NotAllowedError")) {
    const name = (err as Error).name
    if (name === "NotAllowedError" || name === "AbortError") return t("Opération annulée ou délai dépassé.")
    if (name === "InvalidStateError") return t("Cette passkey est déjà enregistrée sur cet appareil.")
    if (name === "SecurityError") return t("Passkeys refusées : nom de domaine ou certificat non valide.")
  }
  if (err instanceof Error) return err.message
  return t("Erreur inconnue.")
}

/** Field messages of a validation problem as one text (each one ends with a period). */
function fieldMessages(errors?: Record<string, string>): string {
  const msgs = [...new Set(Object.values(errors ?? {}).map((m) => m.trim()).filter(Boolean))]
  return msgs.map((m) => (/[.!?…]$/.test(m) ? m : `${m}.`)).join(" ")
}

/** Field level message from a 422 validation problem. */
export function fieldError(err: unknown, field: string): string | undefined {
  if (err instanceof ApiError && err.errors) return err.errors[field]
  return undefined
}

/**
 * Error of a field of a list item ("channels.2.url"). The server names an item by its place in what was sent (`sent`:
 * the local keys, in that order): the list may have changed since.
 */
export function itemFieldError(err: unknown, list: string, sent: string[], key: string, field: string): string | undefined {
  const i = sent.indexOf(key)
  return i < 0 ? undefined : fieldError(err, `${list}.${i}.${field}`)
}

export function toastError(err: unknown, title?: string) {
  // Already reported by a global handler (e.g. read-only cluster node).
  if (err instanceof ApiError && err.notified) return
  const msg = errorMessage(err)
  if (title) toast.error(title, { description: msg })
  else toast.error(msg)
}

/**
 * Message for a form-level error line: undefined when the error is fully
 * described by the given field errors (already shown next to the fields).
 */
export function formError(err: unknown, fields: string[] | ((key: string) => boolean)): string | undefined {
  if (!err) return undefined
  if (err instanceof ApiError && err.errors) {
    // Messages for fields the form does not show (e.g. "data.foo") go on the form-level line.
    const shown = typeof fields === "function" ? fields : (k: string) => fields.includes(k)
    const unknown = Object.entries(err.errors).filter(([k]) => !shown(k))
    if (unknown.length === 0) return undefined
    return unknown.map(([, v]) => v).join(" ")
  }
  return errorMessage(err)
}
