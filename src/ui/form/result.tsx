/**
 * The result that replaces the form after a final outcome. The Model holds no
 * value by then (I9). Browser code; pure functions of their props.
 *
 * Its box is styled in `styles.css` (`.outcome`), not with utility classes,
 * because the documents' static messages (`../browser/mount.tsx`,
 * `scripts/build-ui.ts`) draw the same box without React.
 */
import { CircleAlertIcon, CircleCheckIcon, InfoIcon } from "lucide-react"
import { MIN_SENSITIVE_LENGTH } from "../../domain/limits.ts"
import type { FinalPhase } from "./model.ts"
import {
  IDS,
  localSelected,
  type PartProps,
  SecretName,
  shownLocation,
  StoreLocation,
} from "./parts.tsx"
import { selectedLifetime, selectedStore } from "./storage.ts"
import {
  displayName,
  formatDateTime,
  formatLifetime,
  LINK_TEXT,
  PAGE_TEXT,
  STORE_TEXT,
} from "./text.ts"

type ResultProps = Pick<PartProps, "session" | "view"> & { readonly name: string }

/** Shown instead of "Nothing was stored" when an earlier attempt may have stored. */
const UncertainNote = ({ session, view, name }: ResultProps) =>
  localSelected(session, view) ? (
    <p>
      {STORE_TEXT.localUncertainStart}
      <SecretName name={name} />
      {STORE_TEXT.localUncertainEnd}
    </p>
  ) : (
    <p>
      An earlier attempt from this page may have reached secrets: check your password manager for{" "}
      <SecretName name={name} /> before asking again.
    </p>
  )

/**
 * I2/I11: where the secret was stored, from the user's own choice; for a store
 * that expires, the server's `storedUntil` when its result carries one,
 * otherwise the chosen lifetime ("for up to"). Fixed text plus a formatted
 * time; nothing typed.
 */
const StoredWhere = ({ session, view, name }: ResultProps) => {
  const store = selectedStore(session, view)
  if (store === undefined) {
    return (
      <p>
        <SecretName name={name} /> is now in your password manager. The agent can use it without
        ever being given it.
      </p>
    )
  }
  if (store.id === "local") {
    const until = view.storedUntil === null ? undefined : formatDateTime(view.storedUntil)
    const lifetime = selectedLifetime(session, view)
    return (
      <p>
        <SecretName name={name} />
        {STORE_TEXT.storedLocalStart}
        {until !== undefined ? (
          <>
            {STORE_TEXT.storedUntil}
            <strong>{until}</strong>
          </>
        ) : (
          lifetime !== undefined && (
            <>
              {STORE_TEXT.storedForUpTo}
              <strong>{formatLifetime(lifetime)}</strong>
            </>
          )
        )}
        {STORE_TEXT.storedEnd}
      </p>
    )
  }
  const vault = shownLocation(store.location)
  return (
    <p>
      <SecretName name={name} />
      {STORE_TEXT.storedOnePasswordStart}
      {vault !== "" && (
        <>
          {STORE_TEXT.storedInVaultStart}
          <StoreLocation vault={vault} />
          {STORE_TEXT.storedInVaultEnd}
        </>
      )}
      {STORE_TEXT.storedEnd}
    </p>
  )
}

const TITLE: Readonly<Record<FinalPhase, string>> = {
  stored: "Stored",
  gone: "This request is no longer valid",
  exists: "A secret with this name already exists",
  expired: "This request has expired",
  cancelled: "Cancelled",
  confirming: LINK_TEXT.confirmingTitle,
  declined: LINK_TEXT.declinedTitle,
  failed: LINK_TEXT.failedTitle,
  notRunning: "secrets is no longer running",
}

const ResultBody = ({
  session,
  view,
  name,
  phase,
}: ResultProps & { readonly phase: FinalPhase }) => {
  const secretName = <SecretName name={name} />
  const uncertain = view.uncertain && <UncertainNote session={session} view={view} name={name} />
  switch (phase) {
    case "stored": {
      const plain = view.notSecret.map(displayName)
      return (
        <>
          <StoredWhere session={session} view={view} name={name} />
          {plain.length > 0 && (
            <p>
              {`You marked ${plain.join(", ")} as not secret: a value shorter than ${MIN_SENSITIVE_LENGTH} characters there can show up in command output the agent reads.`}
            </p>
          )}
        </>
      )
    }
    case "gone":
      return (
        <>
          <p>
            The request to store {secretName} has expired or was already used.
            {!view.uncertain &&
              " Nothing from this page was stored. Ask the agent to make a new request."}
          </p>
          {uncertain}
        </>
      )
    case "exists":
      return session.storage === undefined ? (
        <p>
          Nothing was changed: {secretName} is already in your password manager, and this request
          didn't ask to replace it.
        </p>
      ) : (
        <p>
          {STORE_TEXT.existsStart}
          {secretName}
          {STORE_TEXT.existsEnd}
        </p>
      )
    case "expired":
      return (
        uncertain || (
          <p>Nothing was stored for {secretName}. Ask the agent to make a new request.</p>
        )
      )
    case "cancelled":
      return uncertain || <p>Nothing was stored for {secretName}.</p>
    case "confirming":
      return <p>{LINK_TEXT.confirmingBody}</p>
    case "declined":
      return (
        <p>
          {LINK_TEXT.declinedBody}
          {secretName}
          {LINK_TEXT.askAgain}
        </p>
      )
    case "failed":
      return (
        <p>
          {LINK_TEXT.failedBody}
          {secretName}
          {LINK_TEXT.askAgain}
        </p>
      )
    case "notRunning":
      return (
        <>
          <p>
            This page checks that it is talking to the secrets tool before it sends anything, and
            the tool didn't answer. Nothing was sent. If the agent still needs {secretName}, ask it
            for a new link.
          </p>
          {uncertain}
        </>
      )
  }
}

/** The local page's last lines: what is left to do is in the client, not here. */
const AfterThePage = ({ phase }: { readonly phase: FinalPhase }) => (
  <>
    {/* Without a server there is nothing in the client that waits for this page. */}
    {phase !== "notRunning" && (
      <p>{phase === "confirming" ? PAGE_TEXT.backForLink : PAGE_TEXT.back}</p>
    )}
    <p className="text-muted-foreground">{PAGE_TEXT.close}</p>
  </>
)

/** Red for what went wrong, green for stored, neither for what the user (or time) decided. */
const TONE: Readonly<Record<FinalPhase, "success" | "neutral" | "error">> = {
  stored: "success",
  cancelled: "neutral",
  expired: "neutral",
  confirming: "neutral",
  declined: "neutral",
  gone: "error",
  exists: "error",
  failed: "error",
  notRunning: "error",
}
const ICON = { success: CircleCheckIcon, neutral: InfoIcon, error: CircleAlertIcon }

export const Result = ({
  session,
  view,
  name,
  phase,
  inChat,
}: ResultProps & { readonly phase: FinalPhase; readonly inChat: boolean }) => {
  const tone = TONE[phase]
  const Icon = ICON[tone]
  return (
    <section
      className={`outcome outcome-${tone}`}
      role={tone === "success" || phase === "confirming" ? "status" : "alert"}
    >
      <Icon />
      <h2 id={IDS.outcome} tabIndex={-1}>
        {TITLE[phase]}
      </h2>
      <ResultBody session={session} view={view} name={name} phase={phase} />
      {!inChat && <AfterThePage phase={phase} />}
    </section>
  )
}
