/**
 * What the App shows instead of the form when it cannot encrypt what the user
 * would type (I12): no usable WebCrypto (the chat app shows it outside a
 * secure context) or no usable key. It takes no input then, and says how to
 * store the secret without this form. Browser code; pure.
 *
 * The way named is one this session's stores allow (I11): `secrets add` puts
 * a secret in the local store and refuses while only 1Password is enabled, so
 * then it is the item to make or edit there.
 */
import { displayName, displayText, MAX_LOCATION_DISPLAY } from "../form/text.ts"
import type { IntakeFormProps } from "../session.ts"

const DEFAULT_FIELD = "value"

/** `secrets add NAME`, with the fields when they are not the default one. */
const addCommand = (name: string, fields: ReadonlyArray<string>): string => {
  const isDefault = fields.length === 1 && fields[0] === DEFAULT_FIELD
  const flags = isDefault ? [] : fields.map((field) => `--field ${displayName(field)}`)
  return ["secrets add", name, ...flags].join(" ")
}

const inOnePassword = (session: IntakeFormProps, name: string, vault: string): string => {
  const where = vault === "" ? "In 1Password" : `In 1Password, in the vault \u201C${vault}\u201D`
  if (session.overwrite) return `${where}, edit the item ${name}.`
  const labels = session.fields.map((field) => `\u201C${displayName(field)}\u201D`).join(", ")
  const fields = session.fields.length === 1 ? "a field" : "fields"
  return `${where}, create an item titled exactly ${name}, with ${fields} labelled exactly ${labels} (a password field for each secret value).`
}

export const cannotEncrypt = (
  session: IntakeFormProps,
): { readonly title: string; readonly body: string } => {
  const name = displayName(session.name)
  const stores = session.storage?.providers
  const onePassword = stores?.find((store) => store.id === "onepassword")
  const byHand =
    stores === undefined || stores.some((store) => store.id === "local")
      ? `In a terminal, run ${addCommand(name, session.fields)}, which asks for each value without showing it and keeps the secret in the local store on this computer.`
      : inOnePassword(
          session,
          name,
          displayText(onePassword?.location ?? "", MAX_LOCATION_DISPLAY).text,
        )
  return {
    title: "This chat app can't encrypt what you type",
    body: `So this form asks for nothing, and nothing will be stored. You can store the secret yourself. ${byHand}`,
  }
}
