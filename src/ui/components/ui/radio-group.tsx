import { cn } from "cn"

/**
 * base-mira's RadioGroup, but on native `<input type="radio">`s in a
 * `<fieldset>` (the caller's `FieldSet`, whose legend names the group). Base
 * UI's items are focusable `<span role="radio">`s beside hidden inputs; here
 * the browser groups them by `name`, moves between them with the arrow keys
 * and stops once for Tab. The classes differ from the registry's as
 * `checkbox.tsx`'s do.
 */
function RadioGroup({ className, ...props }: React.ComponentProps<"div">) {
  return <div data-slot="radio-group" className={cn("grid w-full gap-3", className)} {...props} />
}

function RadioGroupItem({ className, ...props }: Omit<React.ComponentProps<"input">, "type">) {
  return (
    <span data-slot="radio-group-control" className="relative inline-flex size-4 shrink-0">
      <input
        type="radio"
        data-slot="radio-group-item"
        className={cn(
          "peer size-4 shrink-0 cursor-[inherit] appearance-none rounded-full border border-ring/80 outline-none checked:border-primary checked:bg-primary focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-offset-card disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-2 aria-invalid:ring-destructive/20 dark:bg-input/30 dark:checked:bg-primary dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 forced-colors:appearance-auto",
          className,
        )}
        {...props}
      />
      <span
        data-slot="radio-group-indicator"
        className="pointer-events-none absolute inset-0 m-auto size-2 rounded-full bg-primary-foreground opacity-0 peer-checked:opacity-100 forced-colors:hidden"
      />
    </span>
  )
}

export { RadioGroup, RadioGroupItem }
