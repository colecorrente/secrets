/**
 * I11, only with a `storage` offer: a store picker (a radio group with a
 * legend) when two stores are offered, a lifetime picker for a store that
 * expires, and always one fixed sentence saying what the selected store
 * means, visible without any interaction. The offer's location goes through
 * `text.ts`. Browser code; pure functions of their props.
 */
import { cn } from "cn"
import { ClockAlertIcon, InfoIcon } from "lucide-react"
import { Alert, AlertDescription } from "../components/ui/alert.tsx"
import { FieldLegend, FieldSet } from "../components/ui/field.tsx"
import { Label } from "../components/ui/label.tsx"
import { RadioGroup, RadioGroupItem } from "../components/ui/radio-group.tsx"
import type { StorageOfferEntry } from "../session.ts"
import { IntakeFormMessage } from "./model.ts"
import { IDS, type PartProps, shownLocation, StoreLocation } from "./parts.tsx"
import { lifetimeChoices, selectedLifetime, selectedStore } from "./storage.ts"
import { formatLifetime, STORE_TEXT } from "./text.ts"

interface Choice {
  readonly value: string
  readonly text: string
  readonly checked: boolean
  readonly message: IntakeFormMessage
}

/** One picker: native radios with a shared `name`, so arrow keys move between them. */
const Picker = ({
  legend,
  group,
  choices,
  inline = false,
  disabled,
  send,
}: Pick<PartProps, "send"> & {
  readonly legend: string
  readonly group: string
  readonly choices: ReadonlyArray<Choice>
  readonly inline?: boolean
  readonly disabled: boolean
}) => (
  <FieldSet aria-describedby={IDS.storeNote}>
    <FieldLegend variant="label">{legend}</FieldLegend>
    <RadioGroup className={cn("gap-2", inline && "flex flex-wrap gap-x-5")}>
      {choices.map(({ value, text, checked, message }) => (
        <Label key={value} className="cursor-pointer font-normal">
          <RadioGroupItem
            name={group}
            value={value}
            checked={checked}
            disabled={disabled}
            onChange={(event) => {
              if (event.currentTarget.checked) send(message)
            }}
          />
          {text}
        </Label>
      ))}
    </RadioGroup>
  </FieldSet>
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
      {offer.providers.length > 1 && (
        <Picker
          legend={STORE_TEXT.storeLegend}
          group="intake-store"
          disabled={submitting}
          send={send}
          choices={offer.providers.map(({ id }) => ({
            value: id,
            text: STORE_TEXT.option[id],
            checked: id === store.id,
            message: IntakeFormMessage.ChoseStore({ provider: id }),
          }))}
        />
      )}
      {store.expiry !== undefined && (
        <Picker
          legend={STORE_TEXT.lifetimeLegend}
          group="intake-lifetime"
          inline
          disabled={submitting}
          send={send}
          choices={lifetimeChoices(store.expiry).map((seconds) => ({
            value: String(seconds),
            text: formatLifetime(seconds),
            checked: seconds === lifetime,
            message: IntakeFormMessage.ChoseLifetime({ seconds }),
          }))}
        />
      )}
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
