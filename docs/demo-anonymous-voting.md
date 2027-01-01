# Try anonymous voting in the web app (local devnet)

A hands-on run of the web app's anonymous-election screens (spec sections 19 and 20) on a local chain. The script
`apps/api/bench/demo-anonymous.ts` plays the organiser and the two trustees; you play the voters in the browser.
DEVNET ONLY: everything uses anvil's public development keys and an insecure, fast encryption scheme.

Needs Node 22, Foundry (anvil, forge) and a bash shell (on Windows: Git Bash or WSL).

1. `npm ci`, then start the chain in one terminal: `./scripts/devnet.sh --keep` (wait for "devnet ready").
2. Start the API in a second terminal, from `apps/api`:
   `RELAYER_PRIVATE_KEY=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a RELAY_POLICY=open npm start`
3. Start the web app in a third terminal, from `apps/web`: `npm run dev`, then open the address it prints
   (usually http://localhost:5173).
4. From `apps/api`: `npx tsx bench/demo-anonymous.ts setup`. The election is now open for registration.
5. In the web app, open **Elections**, pick a voter in the "devnet account…" list (Academic 1, Staff 1, Student 1 and
   so on) and press **Register**. Switch accounts by reloading the page. Register two or three voters.
6. `npx tsx bench/demo-anonymous.ts open` moves the chain's clock to the start of voting.
7. In the web app, vote with each registered account. Vote again with one of them, or cast a blank ballot: only the
   last ballot counts. Unregistered accounts cannot vote.
8. `npx tsx bench/demo-anonymous.ts close` moves the clock past the end; the trustees decrypt and decide.
9. In the web app, the election shows only the outcome. Press **Check the result** to check every proof.

`HIDDEN=0` on `setup` and `close` publishes the totals instead of only the outcome; `TURNOUT_BPS` sets the quorum
(default 2,000 basis points, so a few voters decide). `setup` again starts a new election; restart the chain with
step 1 to begin from nothing.
