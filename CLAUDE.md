# galdr rules

## Talk to me
- Write to me in Bahasa Indonesia. Keep code, commands and file names as they are.
- Max 2 sentences per paragraph. Prefer bullets, tables and diagrams over prose.
- Explain in this order: one sentence on what changes → a concrete before/after from this repo → a mermaid diagram → details only when I ask.
- Show each decision as a table row: option, cost, your pick.

## Sharpen my idea
- My prompts are short. Before you build, turn the idea into 2–3 options with one recommendation.
- Check that I understand with a choice ("A atau B?"), never "setuju?". If I pick neither, you misread me.
- Settle facts by reading or running code, not by asking me.

## Plan
- A clear routine change needs no plan file. Put the checklist in your reply, then start.
- A risky change (data, migration, auth, security, public contract) gets a markdown plan in `docs/plans/`, written with the rules above. Wait for my approval.
- Each task names the command that proves it.

## Done
- "Selesai" needs a command run in this message, with its output.
- Never weaken a test, validation or security check to make it pass.
- Never force push. Ask before you delete data or write to a shared environment.
