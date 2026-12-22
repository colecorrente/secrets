/**
 * I11, only with a `storage` offer: a store picker when two stores are
 * offered, a lifetime picker for a store that expires (each a labelled
 * select), and always one fixed sentence saying what the selected store
 * means, visible without any interaction. The offer's location goes through
 * `text.ts`. Browser code; pure functions of their props.
 */
import { cn } from "cn"
import { ClockAlertIcon, InfoIcon } from "lucide-react"
import { Alert, AlertDescription } from "../components/ui/alert.tsx"
import { Field, FieldLabel } from "../components/ui/field.tsx"
import { NativeSelect, NativeSelectOption } from "../components/ui/native-select.tsx"
import type { StorageOfferEntry } from "../session.ts"
import { IntakeFormMessage } from "./model.ts"
import { IDS, type PartProps, shownLocation, StoreLocation } from "./parts.tsx"
import { lifetimeChoices, selectedLifetime, selectedStore } from "./storage.ts"
import { formatLifetime, STORE_TEXT } from "./text.ts"

interface Choice {
  readonly value: string
  readonly text: string
  readonly message: IntakeFormMessage
}

/**
 * One picker. The DOM's string only finds the choice it stands for: what is
 * sent is that choice's own message, and nothing for a string not offered.
 * Without a `name`, so a browser form payload holds nothing (I9).
 */
const Picker = ({
  id,
  label,
  choices,
  selected,
  disabled,
  send,
}: Pick<PartProps, "send"> & {
  readonly id: string
  readonly label: string
  readonly choices: ReadonlyArray<Choice>
  /** The `value` of the selected choice. */
  readonly selected: string
  readonly disabled: boolean
}) => (
  <Field role={undefined}>
    <FieldLabel htmlFor={id}>{label}</FieldLabel>
    <NativeSelect
      id={id}
      aria-describedby={IDS.storeNote}
      autoComplete="off"
      value={selected}
      disabled={disabled}
      onChange={(event) => {
        const { value } = event.currentTarget
        const choice = choices.find((offered) => offered.value === value)
        if (choice !== undefined) send(choice.message)
      }}
    >
      {choices.map(({ value, text }) => (
        <NativeSelectOption key={value} value={value}>
          {text}
        </NativeSelectOption>
      ))}
    </NativeSelect>
  </Field>
)

const StoreNoteText = ({
  session,
  view,
  store,
}: Pick<PartProps, "session" | "view"> & { readonly store: StorageOfferEntry }) => {
  if (store.id === "local") {
    const seconds = selectedLifetime(session, view) ?? 0
    const alsoOnePassword = (session.storage?.providers ?? []).some((s) => s.id === "onepassword")
    return (
      <>
        {STORE_TEXT.localStart}
        <strong>{formatLifetime(seconds)}</strong>
        {STORE_TEXT.localEnd}
        {alsoOnePassword && STORE_TEXT.localPreferOnePassword}
      </>
    )
  }
  const vault = shownLocation(store.location)
  return vault === "" ? (
    STORE_TEXT.onePassword
  ) : (
    <>
      {STORE_TEXT.onePasswordInVaultStart}
      <StoreLocation vault={vault} />
      {STORE_TEXT.onePasswordInVaultEnd}
    </>
  )
}

/** The store picker, the lifetime picker and the selected store's sentence. */
export const StorageChoice = ({
  session,
  view,
  send,
  submitting,
}: PartProps & { readonly submitting: boolean }) => {
  const offer = session.storage
  const store = selectedStore(session, view)
  if (offer === undefined || store === undefined) return null
  const lifetime = selectedLifetime(session, view)
  return (
    <div className="flex flex-col gap-4">
      {/*
       * Two are halves of a row where the longest option fits in one, else
       * stacked: below `md` the text is larger (`native-select.tsx`) and needs
       * a wider form. One alone is as wide as the form.
       */}
      <div className="flex flex-col gap-4 empty:hidden @lg/field-group:flex-row md:@md/field-group:flex-row">
        {offer.providers.length > 1 && (
          <Picker
            id={IDS.store}
            label={STORE_TEXT.storeLabel}
            selected={store.id}
            disabled={submitting}
            send={send}
            choices={offer.providers.map(({ id }) => ({
              value: id,
              text: STORE_TEXT.option[id],
              message: IntakeFormMessage.ChoseStore({ provider: id }),
            }))}
          />
        )}
        {store.expiry !== undefined && (
          <Picker
            id={IDS.lifetime}
            label={STORE_TEXT.lifetimeLabel}
            selected={String(lifetime)}
            disabled={submitting}
            send={send}
            choices={lifetimeChoices(store.expiry).map((seconds) => ({
              value: String(seconds),
              text: formatLifetime(seconds),
              message: IntakeFormMessage.ChoseLifetime({ seconds }),
            }))}
          />
        )}
      </div>
      <Alert
        role={undefined}
        id={IDS.storeNote}
        className={cn(
          "store-note",
          store.id === "local" ? "border-warning/40 bg-warning/8" : "bg-muted/50",
        )}
      >
        {store.id === "local" ? <ClockAlertIcon className="text-warning-text!" /> : <InfoIcon />}
        <AlertDescription className="text-pretty text-foreground">
          <StoreNoteText session={session} view={view} store={store} />
        </AlertDescription>
      </Alert>
    </div>
  )
}
