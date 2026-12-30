import { Show } from "@solidjs/web";
import { createEffect, createSignal, flush } from "solid-js";
import { Copy } from "./copy";
import { type FixDetail, seenFix } from "./detail";
import { Icon } from "./icon";
import { place } from "./places";
import { session } from "./session";

// The panels of one fix. They say what a person does in the terminal. The page itself runs nothing, and it shows
// no command that approves.

export type PanelName = "approve" | "undo";

/** The fix of the place, when its state can be shown. */
export function shownFix(): FixDetail | undefined {
  const now = seenFix();
  return now.is === "shown" && !now.detail.not_read_yet ? now.detail : undefined;
}

/** The gateway takes a question only from a user with a role. */
export const hasRole = () => {
  const now = session();
  return now.is === "open" && now.role !== null;
};

export const isApprover = () => {
  const now = session();
  return now.is === "open" && now.role === "approver";
};

/** The panel that the fix has a button for now. A fix never has both. */
export function panelOf(fix: FixDetail | undefined): PanelName | undefined {
  if (!fix || !isApprover()) return undefined;
  if (fix.state === "waiting") return "approve";
  return fix.state === "kept" || fix.state === "undo_failed" ? "undo" : undefined;
}

export const PANEL_TITLES: Record<PanelName, string> = { approve: "Approve in the terminal", undo: "Undo in the terminal" };

const [asked, setAsked] = createSignal<{ readonly name: PanelName; readonly hash: string } | undefined>(undefined);

/** The open panel. It is there only as long as its button would be. */
export function panel(): PanelName | undefined {
  const now = asked();
  return now && now.hash === place().hash && panelOf(shownFix()) === now.name ? now.name : undefined;
}
/** The panel was closed by something else than the person. It then does not come back by itself. */
export const panelLeft = () => asked() !== undefined && panel() === undefined;
export const forgetPanel = () => void setAsked(undefined);

/** Opens the panel of the fix. `false`: the fix has no such panel now. */
export function openPanel(name: PanelName): boolean {
  if (panelOf(shownFix()) !== name) return false;
  setAsked({ name, hash: place().hash });
  flush();
  document.querySelector<HTMLElement>(".panel h2")?.focus();
  return true;
}

/** Closes the panel. The focus goes back to its button. */
export function closePanel(): void {
  forgetPanel();
  flush();
  document.querySelector<HTMLElement>(".opens")?.focus();
}

const undoCommand = (id: string) => `seawall fix reverse ${id}`;

/** The one command that undoes a fix through the gateway. */
export const UndoCommand = (props: { id: string }) => <Copy text={undoCommand(props.id)} label="The undo command" />;

export function PutBack(props: { server: string }) {
  return (
    <p>
      <bdi>{props.server}</bdi> is not in the scope file, so the gateway takes no command for it. Put the server back into
      the scope file first.
    </p>
  );
}

function Approve() {
  return (
    <>
      <p>This page cannot approve. Your key stays out of the browser.</p>
      <p>
        This page does not show the command yet. The terminal shows the whole plan before you sign it, with each change
        that it makes.
      </p>
    </>
  );
}

function Undo(props: { of: FixDetail }) {
  return (
    <>
      <Show when={props.of.undo === "held"}>
        <Show when={props.of.in_scope} fallback={<PutBack server={props.of.server} />}>
          <p>
            <bdi>{props.of.server}</bdi> gets its old settings back. The problem is open again after that.
          </p>
          <UndoCommand id={props.of.id} />
          <p>
            A person in the group seawall-approvers runs it.
            <Show when={props.of.state === "kept"}> The gateway refuses it while another fix waits or runs on this server.</Show>
          </p>
        </Show>
      </Show>
      <Show when={props.of.undo === "lost"}>
        <p>
          The gateway does not have this plan any more, because it started again after the fix. So "seawall fix reverse"
          cannot undo it.
        </p>
        <h3>
          As root on <bdi>{props.of.server}</bdi>
        </h3>
        <Copy text={`sudo /usr/local/sbin/seawall-helper reverse ${props.of.id}`} label="The undo command for root on the server" />
        <p>
          This command does not go through the gateway, so the record does not learn of this undo. The fix stays "Kept"
          here, and the next check shows the problem again.
        </p>
        <p>If the command fails, helper/install.md says what its exit code means.</p>
      </Show>
      <Show when={props.of.undo === "not_known"}>
        <p>
          Nobody knows yet whether the undo command can work. The gateway has not confirmed that it can still undo
          this fix. The page asks it again every few seconds.
        </p>
      </Show>
    </>
  );
}

/** The open panel, in the place of the facts. */
export function Panel(props: { name: PanelName; of: FixDetail }) {
  return (
    <aside class="props panel" aria-label={PANEL_TITLES[props.name]}>
      <header>
        <h2 tabindex="-1">{PANEL_TITLES[props.name]}</h2>
        <button class="ib" type="button" aria-label="Close" title="Close  Esc" onClick={closePanel}>
          <Icon name="close" />
        </button>
      </header>
      <Show when={props.name === "undo"} fallback={<Approve />}>
        <Undo of={props.of} />
      </Show>
    </aside>
  );
}

/** Forgets a panel whose button went away. The page then gives the focus to the title of the fix. */
export const usePanel = () => createEffect(panelLeft, (left) => void (left && forgetPanel()));
