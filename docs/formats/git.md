# Git Commit Timestamp Format (`git`)

> **Local-Demo Technique Only:** Rewriting author timestamps on duplicated commits is forgery-adjacent. **Never** use this technique to alter shared history or impersonate another contributor's timing. Pushing the generated branch anywhere makes the timestamp manipulation obvious.

## Theory & Encoding
- Encodes **5 bits per commit** (`0..=31`) in the seconds-of-minute of each duplicated commit's **author** timestamp (`author.time.seconds % 60 & 0x1F`).
- Embedding keeps each commit in the exact same minute by choosing the closer of `val` or `val + 32` (for `val < 28`).
- Only the `K = ceil(envelope_bits / 5)` newest commits on the first-parent chain are duplicated. They are rebuilt **oldest-to-newest** so each duplicated commit's first parent points at the newly written OID of its predecessor, and the oldest duplicated commit points at the original untouched ancestor.
- **New branch only:** Uses `PreviousValue::MustNotExist`. Never moves `HEAD` or modifies any existing branch or commit.

## Limits & Capacity
- **Minimum commits:** **85 commits** are required just to hold the 53-byte encrypted envelope (`ceil(53 * 8 / 5) = 85`). Each additional byte of payload needs ~1.6 commits.
- Configurable history walk bound via `Limits::max_git_commits` (default `100,000`).
- Signed commits lose their `gpgsig` header when duplicated (reported via warning).

## Demo Repo Helper
Generate a throwaway local repository with 120 commits:
```sh
./scripts/make_demo_git_repo.sh /tmp/whisperbit-demo 120
whisperbit capacity /tmp/whisperbit-demo
whisperbit embed --in /tmp/whisperbit-demo --payload secret.txt --out stego
whisperbit extract --in /tmp/whisperbit-demo --branch stego --out recovered.txt
```

## Detection
This format is **immediately exposed** to anyone who inspects the repository:
- Running `git log --format="%H %ai %ci"` reveals author vs. committer timestamp divergence.
- Diffing the new branch against the source branch shows duplicated commits with identical trees/messages and altered author seconds.
- Over many commits, seconds `28..31` occur at roughly 2× the frequency of `0..27` and `32..59`.
- Stripped `gpgsig` headers are also obvious.
- **False-positive caveat for `whisperbit detect`:** legitimate `git commit --amend`, `git rebase`, `git cherry-pick`, and squash-merges also create author vs. committer timestamp mismatches (including same-minute mismatches), so that heuristic alone is not proof of steganography.
