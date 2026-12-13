import * as vscode from "vscode";
import {
  applyAnswer,
  hostReviewUrl,
  INITIAL_RATING_PROMPT_STATE,
  RatingPromptAnswer,
  RatingPromptState,
  recordUse,
  REPOSITORY_URL,
  shouldPrompt,
} from "../utils/ratingPrompt";

const STATE_KEY = "certview.ratingPrompt";
const RATE_ACTION = "Rate";
const STAR_ACTION = "Star on GitHub";
const LATER_ACTION = "Later";
const NEVER_ACTION = "Don't ask again";

const ANSWERS: Readonly<Record<string, RatingPromptAnswer>> = {
  [RATE_ACTION]: "rate",
  [STAR_ACTION]: "star",
  [LATER_ACTION]: "later",
  [NEVER_ACTION]: "never",
};

/** Called after a document was parsed and displayed without errors. */
export type SuccessfulViewListener = () => void;

/**
 * Counts days with a successfully displayed document and occasionally asks for a
 * rating (VS Code Marketplace or Open VSX, depending on the editor) or a GitHub star.
 */
export function createRatingPrompt(context: vscode.ExtensionContext): SuccessfulViewListener {
  const isFirstSession = readState(context).firstUseAt === undefined;
  let promptedThisSession = false;

  const onSuccessfulView = async (): Promise<void> => {
    const now = new Date();
    const state = recordUse(readState(context), now);
    await context.globalState.update(STATE_KEY, state);

    if (!isEnabled() || !shouldPrompt(state, { isFirstSession, promptedThisSession }, now)) return;
    promptedThisSession = true;
    await showPrompt(context);
  };

  return () => {
    onSuccessfulView().catch(() => undefined);
  };
}

async function showPrompt(context: vscode.ExtensionContext): Promise<void> {
  const selected = await vscode.window.showInformationMessage(
    "Is CertView useful to you? A rating or a GitHub star helps other developers find it.",
    RATE_ACTION,
    STAR_ACTION,
    LATER_ACTION,
    NEVER_ACTION
  );
  const answer = selected === undefined ? undefined : ANSWERS[selected];
  await context.globalState.update(STATE_KEY, applyAnswer(readState(context), answer, new Date()));

  if (answer === "rate") {
    const { publisher, name } = context.extension.packageJSON as { publisher: string; name: string };
    await vscode.env.openExternal(vscode.Uri.parse(hostReviewUrl(vscode.env.appName, publisher, name)));
  } else if (answer === "star") {
    await vscode.env.openExternal(vscode.Uri.parse(REPOSITORY_URL));
  }
}

function readState(context: vscode.ExtensionContext): RatingPromptState {
  return context.globalState.get<RatingPromptState>(STATE_KEY, INITIAL_RATING_PROMPT_STATE);
}

function isEnabled(): boolean {
  return vscode.workspace.getConfiguration("certview").get<boolean>("ratingPrompt.enabled", true);
}

const PROJECT_LINKS: readonly (vscode.QuickPickItem & { readonly url: string })[] = [
  { label: "$(star) Star on GitHub", detail: "A star helps other developers find CertView.", url: REPOSITORY_URL },
  { label: "$(issues) Report an Issue", detail: "Bugs, unsupported files, and feature requests.", url: `${REPOSITORY_URL}/issues/new/choose` },
  { label: "$(comment-discussion) Discussions", detail: "Questions and ideas.", url: `${REPOSITORY_URL}/discussions` },
];

/** Registers the command that opens the project's GitHub pages. */
export function registerProjectLinksCommand(): vscode.Disposable {
  return vscode.commands.registerCommand("certview.projectLinks", async () => {
    const picked = await vscode.window.showQuickPick(PROJECT_LINKS, { placeHolder: "CertView on GitHub" });
    if (picked) await vscode.env.openExternal(vscode.Uri.parse(picked.url));
  });
}
