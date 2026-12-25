import { expect, it } from "vitest"
import { ApiError } from "@/api/client"
import { itemFieldError } from "./errors"

it("l'erreur d'un canal reste sur lui quand la liste change", () => {
  const err = new ApiError({ status: 422, type: "urn:leazone:validation", title: "", errors: { "channels.1.url": "URL attendue" } })
  const sent = ["a", "b", "c"]
  expect(itemFieldError(err, "channels", sent, "b", "url")).toBe("URL attendue")
  for (const other of ["a", "c", "new"]) expect(itemFieldError(err, "channels", sent, other, "url"), other).toBeUndefined()
})
