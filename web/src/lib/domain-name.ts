/* What a domain name says by itself, without the logos (lib/logos). */

const localTlds = new Set(["lan", "local", "home", "internal", "intranet", "localdomain", "localhost", "arpa", "test"])

/** Name that only means something on this network: "nas.maison.lan", "10.168.192.in-addr.arpa", "imprimante". */
export function isLocalName(name: string): boolean {
  const labels = name.toLowerCase().replace(/\.$/, "").split(".")
  return labels.length === 1 || localTlds.has(labels[labels.length - 1])
}

/** First letter of the site: "M" for "telemetry.microsoft.com", "B" for "www.bbc.co.uk". */
export function siteInitial(name: string): string {
  const labels = name.toLowerCase().replace(/\.$/, "").split(".")
  let i = labels.length - 2
  // "co.uk", "com.au": the site is one label further.
  if (i > 0 && labels[i + 1].length === 2 && /^(co|com|net|org|gov|gouv|ac|edu)$/.test(labels[i])) i--
  return (/[a-z0-9]/.exec(labels[Math.max(0, i)] ?? "")?.[0] ?? "?").toUpperCase()
}
