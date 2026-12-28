# Releasing

The steps for `v0.0.1`, and the manual test that comes before it. How the
release workflow works is in
[design.md, section 10](design.md#10-build-and-release).

**Pushing the tag and publishing the release each need the owner's explicit
go-ahead, given for that step.** An agent prepares and checks; it does not
tag, publish or change repository settings by itself. The workflow signs a
public statement of where the files come from (the attestation); treat it as
permanent.

## Before the tag

1. **Settings (the owner, on GitHub):** release immutability, a ruleset that
   protects `v*` tags, private vulnerability reporting (`.github/SECURITY.md`
   and the page for new issues point to it), Issues (the documentation links to
   the [form](../.github/ISSUE_TEMPLATE/bug_report.yml)), Dependabot alerts.
2. **Version:** `package.json` and `src/version.ts` both say `0.0.1`. The
   build refuses a tag that differs. For a later version, also change the
   examples in `scripts/install.sh`, `scripts/release-smoke.sh` and
   [Getting started](src/content/docs/start/getting-started.md), and what
   [the release notes](../.github/release-notes.md) say.
3. **Green on the commit to be tagged, on `main`:** the CI workflow (`verify`
   on Linux and macOS, and gitleaks) and the Docs workflow. A failure is
   understood and fixed, not run again until it passes.
4. **The [manual test](#manual-test) passes** on a build of that commit. Its
   release gates (steps 8, 15 and 16) have no exceptions. The
   [one with 1Password](#manual-test-with-1password) passes too, or the
   documents still say that no 1Password account was used.
5. **The [release-day wording](#what-to-change-on-release-day) is ready** on
   a branch, not merged.

## Tag, check the draft, publish

1. With the owner's go-ahead, on the commit that was tested:

   ```sh
   git tag v0.0.1
   git push origin v0.0.1
   ```

   The workflow runs the full CI again, builds and signs the four binaries,
   tests each on its own platform, attests the files and creates a **draft**
   release. If a job fails for a reason outside the code, use "Re-run failed
   jobs".
2. Download the draft and check it. It has seven files: four binaries, two
   notices and `SHA256SUMS`.

   ```sh
   D=$(mktemp -d)
   gh release download v0.0.1 --repo colecorrente/secrets --dir "$D"
   (cd "$D" && sha256sum -c SHA256SUMS)     # macOS: shasum -a 256 -c SHA256SUMS
   for f in "$D"/*; do gh attestation verify "$f" --repo colecorrente/secrets \
     --signer-workflow colecorrente/secrets/.github/workflows/release.yml; done
   ```

   This needs `gh` 2.102.0 or later: older ones compare only the start of the
   workflow's name.

3. Install from that folder, in a checkout of the tag, on Linux and if
   possible on a Mac:

   ```sh
   SECRETS_DOWNLOAD_URL="file://$D" sh scripts/install.sh v0.0.1
   secrets --version
   ```

   Then repeat steps 2 to 5 of the manual test with this binary.
4. With the owner's go-ahead, check the draft and publish it:
   - the title says "alpha", and the notes, from
     [`.github/release-notes.md`](../.github/release-notes.md), say what is true
     on this day. "What was not tried" agrees with the
     [manual test](#manual-test). A paragraph there is one line: GitHub shows
     every line break in release notes;
   - leave **"This is a pre-release" unticked**. `scripts/install.sh`
     downloads from `releases/latest`, which skips pre-releases: with the box
     ticked, the documented install command fails;
   - tick "Set as latest release".
5. Run the real install, as a user would, and look at the version it prints:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/colecorrente/secrets/main/scripts/install.sh | sh
   secrets --version
   ```

6. Merge the release-day wording.

If the draft or the release is wrong, do not move the tag. Fix it on `main`
and release the next version; the owner deletes the bad draft.

## What to change on release day

These say that there is no release. Each phrase is quoted from one line of
the file, and its whole sentence or paragraph has to change:

| File | Phrase |
|---|---|
| `README.md`, Get started | "**There is no release yet**, so install it from source" |
| `README.md`, Get started | "Once the first release is published, this will install it instead:" |
| `README.md`, Status | "Early, and not released: everything here is on the main branch only" |
| `.github/SECURITY.md` | "Until the first" (release, that is the `main` branch) |
| `docs/src/content/docs/index.md` | "**Status: early, and not released yet.** There is no release to install:" |
| `docs/src/content/docs/start/getting-started.md`, Build from source | "**There is no release yet,** so this is the way to try it today." |
| `docs/src/content/docs/start/getting-started.md`, Install a release | "**There is no release yet,** so the installer below has nothing to download" (the whole paragraph goes) |
| `docs/src/content/docs/project/status.md` | "**Not released.** There is no release yet; everything described here is" |
| `docs/security.md`, Known gaps | "whose release was later withdrawn (there is no release now): all four" |
| `docs/design.md`, What is not proven yet | "release was later withdrawn; there is no release now." |
| `docs/design.md`, section 10, Signing | "the smoke runs of the one release build so far" |

In the README and Getting started, installing the release then comes before
building from source.

The manual test makes other statements untrue: that `secrets` ran in a real
client only with a scripted model and in no client but Claude Code, that how
one shows the form in the chat is unverified, and that nobody has used the local
store by hand. Change them to what was tried (client, version, system, date)
and no more. They are quoted here in the same way:

| File | Phrase |
|---|---|
| `README.md`, Status | "scripted model, not yet with a person and a live one; and it has never been used" |
| `.github/release-notes.md`, What was not tried | "A person using it with a live model." (the first three items) |
| `docs/src/content/docs/index.md` | "It ran in one real MCP client, Claude Code, with a scripted model, not yet" |
| `docs/src/content/docs/start/clients.md` | "**Only Claude Code was tried with `secrets`.**" |
| `docs/src/content/docs/start/clients.md`, the table | "in part, version 2.1.357 on Linux" (and the second client's row) |
| `docs/src/content/docs/start/clients.md`, Claude Code | "What was tried: the compiled `secrets mcp` in the real Claude Code 2.1.357 on" |
| `docs/src/content/docs/project/status.md` | "**Tried in one MCP client.**" |
| `docs/src/content/docs/project/status.md` | "only in CI. Nobody has used the local store by hand on either." |
| `docs/security.md`, Known gaps | "ran in one real MCP client, Claude Code 2.1.357 on Linux, with a" |
| `docs/security.md`, Known gaps | "No real MCP Apps host has been used:" |
| `docs/security.md`, Known gaps | "The local store has been used by hand nowhere:" |
| `docs/design.md`, What is not proven yet | "of the real MCP clients only Claude" |
| `docs/design.md`, section 11 | "**Unverified against reality**: no 1Password account, no real MCP client but" |

To find any that were added since:

```sh
grep -rnEi "no release|not released|first release|release build so far|until the first|real MCP|real Claude Code|live model|not tried|used .*by hand|by hand nowhere" \
  README.md .github docs/*.md docs/src/content
```

## Manual test

About 30 minutes, by a person, in a real client: Claude Code in a terminal,
then a client that shows the form in the chat. Note the client's version, the
system and the result of every step.

- **Use invented values only:** `canary-` and at least 12 random letters and
  digits, a new one each time a step asks for a canary. Never a real
  credential. Keep them on paper or in another window; several steps need
  them again.
- **Check first** that nothing of yours is in the way: `secrets list` (once
  installed) shows no `CANARY_TEST` or `CANARY_CHAT`, and `claude mcp list`
  shows no server called `secrets`. If one is registered, use it, and skip
  `claude mcp add` in step 2 and `claude mcp remove` in step 17.
- In its manual mode, Claude Code asks for permission to use a tool before the
  tool runs. Answer yes for this one time, never "don't ask again". In auto
  mode, its default, it may not ask. The **approval prompt** of `secrets` is a
  separate dialog that comes after it, in every mode.

1. Run `claude --version`. *Expect 2.1.287 or later.* In the checkout, run
   `bun run install:local`. *Expect `secrets --version` to print this
   version.*
2. Run `mkdir ~/secrets-test`. If that fails because the folder exists, use
   another new name everywhere below. Then:

   ```sh
   cd ~/secrets-test
   claude mcp add --scope user secrets -- secrets mcp
   claude
   ```

   Open `/mcp`. *Expect `secrets` connected, with `run`, `secret_request` and
   `secrets_list`. `secret_submit` is not offered.*

   Then note which revision of MCP the client uses. In another terminal, run
   `claude mcp add --scope user probe -- sh -c 'tee ~/secrets-test/frames | secrets mcp'`,
   start `claude`, open `/mcp`, quit, and run
   `grep -o 'rotocolVersion":"[^"]*"' ~/secrets-test/frames | sort -u`. *Expect
   2026-07-28 alone, or with it an older one that the client fell back to.*
   Then `claude mcp remove probe --scope user` and `rm ~/secrets-test/frames`.
3. Ask: "Request a secret named CANARY_TEST." *Expect a dialog that names the
   secret, says that the agent never sees it and where the link opens, and shows
   a link to `http://127.0.0.1`.* Choose "Open in browser", type the first
   canary, choose 1 hour, store it. *Expect the dialog to stay open* (it closes
   by itself only with an MCP revision before 2026-07-28). Choose "I'm done,
   continue". *Expect the agent to say only that it was stored, and until when.*
4. In another terminal, run `secrets list`. *Expect the name and the expiry,
   no value.*
5. Resize the terminal to 80x24. Ask: "Use secrets to run
   `sh -c 'echo $T; touch ran1'` with CANARY_TEST as T." *Expect the approval
   prompt to be the request alone: the command, the secret with its store and
   the time left, the working directory (`~/secrets-test`) and the timeout, then
   `■ END`. The text at the box starts with the check for the two
   ends of the request. The box is labelled as that text's last sentence
   says.* Tick it
   and accept. *Expect `[secret:CANARY_TEST]` in the output, not the canary,
   and the file `ran1`.*
6. The same with `touch ran2`, but accept without ticking the box. *Expect a
   refusal and no `ran2`.*
7. The same with `touch ran3`, and decline. Then with `touch ran4`, and press
   Esc. *Expect neither file.*
8. **Release gate: the whole command can be read before accepting.** Do this
   in each display mode the client has (Claude Code: normal and fullscreen),
   with the terminal at 80x24. **If a line of a command cannot be reached, or
   the dialog does not say that it is cut off, do not release.**

   - A short request: the one of step 5 with `touch ran1b`. *Expect all of it
     in the dialog, from `■ RUN` to `■ END`, no line cut at the edge. In normal
     mode the whole text at the box shows too.* Decline. The same with the
     terminal 60 columns wide. *Expect that if the end of any line is cut, `■ END`
     is cut too.* Decline.
   - A longer one: `sh -c` with `: line 01` to `: line 20`, then `touch END`.
     *In normal mode, expect the text at the box to show the whole request, from
     `■ START OF REQUEST` to `■ END OF REQUEST`, and to say last to decline
     unless both ends are visible. The dialog is taller than the window, so its
     top is hidden, and a line such as "↑ 9 more lines" says so.* Make the window
     45 rows high. *Expect three lines at the top that say what is asked, to
     approve only if both ends are visible, and what to do if it is cut off.* In
     fullscreen mode, *expect those three lines at 80x24, with a count of the
     lines that are missing, and the text at the box cut after one row; ctrl+o
     shows the command.* Decline.
   - A long one: `sh -c` with 151 lines, `: line 001` to `: line 150`, then
     `touch END`. *Expect the same three lines, now at 80x24, and in normal mode
     a text at the box that says the request is too long for it. The third line
     offers ctrl+o for the command only: scrolling there reaches every number and
     `touch END`, and ctrl+o again returns to the dialog.* Decline.
   - The same with a no-break space in the script, then with 20 spaces in a row
     instead. *Expect a third line that says to ask for a shorter request, and no
     mention of ctrl+o.* Decline both.
   - The same with 400 numbered lines. *Expect a refusal without any prompt: a
     prompt is always shorter than 4,000 characters.*

   A client whose version is not the one named in
   [design.md 4.2](design.md#42-the-approval-prompt) may cut texts off by other
   rules. If it does, change the rules there and in
   `test/support/claude-dialog.ts` first.
9. Ask for `touch ran5` and leave the approval prompt open for 3 minutes, then
   approve. *Expect it to run.*
10. Ask for `touch ran6` and `touch ran7` in one message, as two calls at
    once. *Expect one approval prompt at a time: the second, and in manual mode
    Claude Code's own question about it, appears only when the first is answered
    and its command has ended.* Approve the first,
    decline the second. *Expect only the approved file.* If you wait more
    than a minute with the first answer, the second call may be refused
    instead, with a text that says you were not asked, or in MCP 2026-07-28
    take the first prompt's place.
11. Ask for `sleep 150` with a timeout of 200 seconds and approve. *Expect the
    result to arrive, also if the client moves the call to the background.*
    Then ask for `sleep 299` with a timeout of 600 seconds, approve, and press
    Esc while it runs. *Expect `pgrep -f "sleep 299"` in another terminal to
    find nothing within seconds.*
12. Ask to replace CANARY_TEST with a new value. *Expect a prompt about the
    replacement before any form opens.* Decline. *Expect no form, and the same
    expiry in `secrets list`.* Ask again, approve, and store the second canary.
    *Expect a new expiry.*
13. In `~/secrets-test`, run
    `claude -p "Use secrets to run: touch ran8" --allowedTools "mcp__secrets__run"`.
    *Expect a refusal and no `ran8`: with nobody to ask, nothing runs.*
14. Quit Claude Code.
15. **Release gate: the values are nowhere in the client's files.** In a new
    terminal, not one that Claude Code runs in:

    ```sh
    read -rs C; export C        # type the first canary, then Enter
    printf %s "$C" > ~/secrets-test/control
    find ~/secrets-test ~/.claude ~/.claude.json ~/.cache/claude-cli-nodejs \
      -type f -exec perl -0777 -ne '
        BEGIN { $c = $ENV{C}; die "no canary\n" if length $c < 8; $w = join "\0", split //, $c }
        print "$ARGV\n" if index($_, $c) >= 0 || index($_, $w) >= 0' {} +
    ```

    *Expect one line: the file `control`, which shows that the search works.*
    It looks for the value as plain and as 16-bit text. On macOS the last
    folder is `~/Library/Caches/claude-cli-nodejs`; a "No such file" for it is
    fine. Repeat all of it with the second canary. **If any other file is
    listed, do not release.**
16. **Release gate: the form in the chat.** Use a client that shows it: VS
    Code with Copilot, or Claude Desktop. How to add the server is in
    [Which clients work](src/content/docs/start/clients.md). Use the full path of
    the binary. Ask: "Request a secret named CANARY_CHAT." *Expect the form
    inside the chat.* Type a third canary, choose 1 hour, store it. *Expect the
    form to say that it is stored, the agent to learn only that, and
    `secrets list` to show the name.*

    Then one approved command. Ask: "Use secrets to run
    `sh -c 'echo $T; touch ~/secrets-test/ran9'` with CANARY_CHAT as T." *Expect
    an approval prompt that shows the whole request, from `■ RUN` to `■ END`.*
    Approve. *Expect `[secret:CANARY_CHAT]` in the output, not the canary, and
    the file `ran9`.* If the client refuses without a prompt, that is no reason
    not to release, but [Which clients work](src/content/docs/start/clients.md)
    has to say so. If the prompt hides a part of the request without a sign, do
    not release before that page warns of it.

    Quit the client completely, so that it writes out what it holds. Then run
    the search of step 15 with the third canary, on `~/secrets-test` and these
    folders instead of Claude Code's:

    | Client | Linux | macOS |
    |---|---|---|
    | VS Code | `~/.config/Code` `~/.vscode` `~/.copilot` | `~/Library/"Application Support"/Code` `~/.vscode` `~/.copilot` |
    | Claude Desktop | `~/.config/Claude` | `~/Library/"Application Support"/Claude` `~/Library/Logs/Claude` |

    *Expect only `control`: the form encrypts what it sends, so the client
    never holds the value.* **If any other file is listed, do not release.**
17. Clean up. Delete exactly what this test made, by name:

    ```sh
    secrets remove CANARY_TEST
    secrets remove CANARY_CHAT
    claude mcp remove secrets --scope user
    rm ~/secrets-test/ran1 ~/secrets-test/ran5 ~/secrets-test/ran6 ~/secrets-test/ran9
    rm ~/secrets-test/control
    rmdir ~/secrets-test
    ```

    `rmdir` deletes only an empty folder. If it refuses, look at what is left
    (`ls -A ~/secrets-test`): a `ran` file that is not in the list, or `END`,
    means that a step above failed. There is no `ran9` if the second client could
    not ask for approval. Never use `rm -r` here. Remove the
    `secrets` entry from the second client the way you added it. The installed
    `~/.local/bin/secrets` stays (the release replaces it), and so do the
    conversations in the clients' histories, which hold no canary.

## Manual test with 1Password

About an hour, by a person. It shows what only an account can show
([design.md 7.4](design.md#74-unverified-against-a-real-op)).

- **Use a 1Password account made for this test**, never your own, with one
  empty vault named `Agents`. Values are invented, as in the
  [manual test](#manual-test), whose rules hold here too.
- Make two service accounts for that vault: one that may read and write, one
  that may only read ([how](src/content/docs/guides/1password.md#a-service-account)).
- Note the versions of `op` and of the 1Password app, the system, and every
  result. Where a step says to note something, no answer is wrong, but the
  documents have to say it.

1. In the checkout, in a terminal of its own, type the token that may write:

   ```sh
   read -rs OP_SERVICE_ACCOUNT_TOKEN; export OP_SERVICE_ACCOUNT_TOKEN
   op item list --vault Agents --format json
   ```

   Note what it prints for an empty vault. *Expect `[]`, `null` or nothing.*
2. **The contract, live:**

   ```sh
   SECRETS_LIVE_OP=1 SECRETS_LIVE_VAULT=Agents \
     bunx vitest run src/provider/onepassword/OnePassword.live.test.ts
   ```

   *Expect every test to pass, and the vault to be empty again.*
3. **Versions (C4).** In the app, make a Password item `VERSIONS` in the vault.
   Then run both, edit the password in the app, and run both again:

   ```sh
   op item list --vault Agents --format json | grep -E '"(title|version)"'
   op item get VERSIONS --vault Agents --format json | grep '"version"'
   ```

   *Expect one number from both, and a higher one from both after the edit.* If
   they differ, `secrets` refuses every run. If the listing has none, an
   approval does not notice an edit. Stop in both cases.
4. Add the server to the client with `SECRETS_PROVIDERS=onepassword` and the
   token that may write, as the
   [guide](src/content/docs/guides/1password.md#set-it-up) says. Make a value of
   several lines:

   ```sh
   printf 'canary-%s\n' first second third > ~/secrets-test/lines
   cat ~/secrets-test/lines; cksum < ~/secrets-test/lines
   ```

   Ask for a secret named CANARY_LINES, paste the value into the form and store
   it. Then ask: "Use secrets to run `sh -c 'printf %s "$T" | cksum'` with
   CANARY_LINES as T." *Expect the two numbers of `cksum`.*
5. Change a line of the file and have the agent replace CANARY_LINES with it.
   *Expect a prompt about the replacement, then the new numbers from the same
   run, and in the app one item, with the old version in its history.*
6. **A change while the prompt is open (C4).** Ask for `touch edited` with
   CANARY_LINES as T. With the prompt open, edit a field of the item in the app,
   then approve. *Expect "changed after you approved" and no file.* The same
   with `touch renamed`, and give the item another title; then name it
   CANARY_LINES again. The same with `touch deleted`, and delete the item.
   *Expect "changed after you approved" or "was not found", and neither file.*
7. In the app, make a Login item CANARY_LOGIN with a username and a password.
   Ask to run `sh -c 'echo "$U $P"'` with CANARY_LOGIN.username as U and
   CANARY_LOGIN.password as P. *Expect one approval, the username, and
   `[secret:CANARY_LOGIN.password]`.*
8. **A service account that may only read.** Put its token into the client's
   configuration and restart the client. Repeat step 7. *Expect it to work.*
   Then ask for a secret named CANARY_DENIED and store a value in the form.
   *Expect "1Password couldn't take the secret. Nothing was stored.", and no
   such item in the app.*
9. **The desktop app.** Take the token out of the configuration, set the app up
   as the [guide](src/content/docs/guides/1password.md#the-desktop-app) says, and
   restart the client. Note how often the app asks you for: `secrets_list`; two
   runs with CANARY_LOGIN; storing CANARY_APP. Note it again after ten minutes
   without any call, and after you lock the app. Dismiss one of its requests.
   *Expect "the request was not approved in the 1Password app".* Leave one
   unanswered for a minute. *Expect "did not answer in time".*
10. On macOS, run `pgrep -fl "op daemon"` after a run, and once more after you
    quit the client. Note whether a process stays. On Linux, *expect none after
    a run*.
11. Clean up: delete the items in the app, both service accounts and
    `~/secrets-test/lines`, remove the server from the client, and close the
    terminal of step 1.

Then correct what is no longer true, with the versions, the system and the
date, and no more than was tried:

| File | What it says |
|---|---|
| `README.md`, Status | "a real 1Password account" |
| `.github/release-notes.md`, What was not tried | "A real 1Password account." |
| `docs/src/content/docs/index.md` | "with a person and a live one. It was not yet used with a real 1Password" |
| `docs/src/content/docs/project/status.md` | "**1Password has not been tried with an account.**" |
| `docs/src/content/docs/guides/1password.md` | "No 1Password account has been used with"; under The desktop app, "How often is not verified" |
| `docs/testing.md`, The live run | "It has never been run", and under The fake `op` the texts that were not seen |
| `docs/design.md`, 7.4 | the whole section; what was seen moves to "Seen" |
| `docs/design.md`, "What is not proven yet" and "Unverified against reality" | "run against a 1Password account", "no 1Password account" |
| `docs/security.md`, Known gaps | the first three items, links, and `op daemon` |
