# prd Android releases

The two repositories release independently. Installing an update requires the
original key, not a new certificate with the same alias. The release job uses
the existing PKCS12 `family-release` private-key entry. Its **public certificate
SHA-256** is `7212a57fc358f304fe775f3b227737355afb3f8a08969685e9fb571e6cbb5d8e`.

## One-time GitHub setup (repository administrator)

Use `msg087/kids-launcher-mdm` and `msg087/kids-mdm-browser`. Browser signing
can be verified without publishing. Both release feeds must be publicly readable for the
existing unauthenticated GitHub poller. Do not make a private browser repo or its
artifacts public simply to enable polling.

1. Protect the default branch (`master` for launcher, `main` for browser).
   Review changes to `.github/workflows/`, native build scripts, the Gradle
   wrapper and build files. Require independent PR review when another
   maintainer is available; don't require an unavailable reviewer for a solo repo.
2. In **Settings → Rules → Rulesets → New tag ruleset**, set enforcement to
   **Active**, target **Include by pattern** `prd-v*`, and enable **Restrict
   creations**. Give bypass only to the designated release administrators/team.
   Create a second active tag ruleset for the same pattern with **Restrict
   updates** and **Restrict deletions**, with no routine bypass. Enable immutable
   releases in the repo's release settings where available. Branch protection
   alone does not restrict tag creation.
3. In **Settings → Environments**, create **`production`** (literally).
   For this solo setup, set **Required reviewers** to `msg087`, and turn
   **Prevent self-review** off. The tag creator can then explicitly approve the
   signing job. With multiple maintainers, use an independent reviewer and turn
   self-review prevention on. Under **Deployment branches and
   tags**, choose **Selected branches and tags**, add a **Tag** rule `prd-v*`,
   and add **no branch rules**. If your plan or reviewer setup can't enforce
   these protections, don't provision the key. The approver checks the exact tag
   commit, reviewed workflow and expected app before approving.
4. In **Settings → Actions → General**, choose read-only default workflow token
   permissions. Build (read) → sign (`production`, no repository token permissions or checkout/Gradle) →
   publish (`contents: write`, no keystore). Signed and unsigned artifacts are
   scoped to the same workflow run. The publisher creates a new release; it
   does not replace assets on existing releases. The tag must point into the
   reviewed default branch history.
5. Configure secrets **after protections are active**, from the machine holding
   the existing key. Run in Bash without tracing; repeat with the other `repo`
   only when appropriate. No secret is passed on the command line or printed:

   ```bash
   set +x
   set -euo pipefail
   repo=msg087/kids-launcher-mdm
   store="$HOME/.local/share/kids-mdm-release"
   pin=7212a57fc358f304fe775f3b227737355afb3f8a08969685e9fb571e6cbb5d8e
   gh auth status
   gh api "repos/$repo/environments/production" --jq '{protection_rules,deployment_branch_policy}'
   gh api "repos/$repo/environments/production/deployment-branch-policies" \
     --jq '.branch_policies[] | [.type,.name]'
   test "$(keytool -exportcert -storetype PKCS12 -keystore "$store/family-release.p12" \
     -alias family-release -storepass:file "$store/password" | sha256sum | cut -d' ' -f1)" = "$pin"
   base64 -w0 < "$store/family-release.p12" |
     gh secret set RELEASE_KEYSTORE --repo "$repo" --env production
   tr -d '\r\n' < "$store/password" |
     gh secret set RELEASE_KEYSTORE_PASSWORD --repo "$repo" --env production
   gh secret list --repo "$repo" --env production
   gh secret list --repo "$repo"
   ```

   For a new environment, the CLI equivalent of creating the reviewer and tag
   policies in step 3 is below (substitute a real reviewer with repo access).
   Do this **before** setting secrets. Check the UI for the bypass setting and
   any pre-existing deployment rules; adding a tag rule doesn't remove broader
   existing rules.

   ```bash
   repo=msg087/kids-launcher-mdm
   reviewer=msg087
   reviewer_id=$(gh api "users/$reviewer" --jq .id)
   jq -n --argjson id "$reviewer_id" \
     '{prevent_self_review:false,reviewers:[{type:"User",id:$id}],
       deployment_branch_policy:{protected_branches:false,custom_branch_policies:true}}' |
     gh api --method PUT "repos/$repo/environments/production" --input - >/dev/null
   gh api --method POST "repos/$repo/environments/production/deployment-branch-policies" \
     -f type=tag -f 'name=prd-v*' >/dev/null
   ```

   Remove old **repository-scoped** copies if present (`gh secret delete
   RELEASE_KEYSTORE --repo "$repo"` and `gh secret delete RELEASE_KEYSTORE_PASSWORD
   --repo "$repo"` **without** `--env`). Remove this repo's access to any org
   copies as well. The alias is not a secret. Keep the encrypted offline backup.
   The browser transports only an encrypted unsigned artifact between jobs.
   Set its separate **repository** transport secret once (no signing key access
   in the build job): `openssl rand -hex 32 | gh secret set BROWSER_ARTIFACT_PASSPHRASE
   --repo msg087/kids-mdm-browser`. Do not rotate it during an active signing run.
   Without publication clearance the signing job verifies the APK and reports
   its public certificate, but uploads no plaintext APK. Publishing additionally
   requires an explicit repo variable, set only
   after approval to distribute: `gh variable set BROWSER_PUBLICATION_CLEARED
   --repo msg087/kids-mdm-browser --body true`.

## Per release

Bump `versionName` and `versionCode` via a reviewed change. The tag is
`prd-v<versionName>` with dotted numeric components; the server requires code
greater than the existing 144 (launcher) or 4 (browser) baseline and strictly
greater than the current published release. From the reviewed default-branch
commit, for example **only for a launcher whose versionName is 0.58.3**:

```bash
git tag -a prd-v0.58.3 -m 'Launcher 0.58.3'
git push origin refs/tags/prd-v0.58.3
```

Approve the `production` deployment in Actions. The workflow tests and builds
without credentials, checks the package, version and three ABIs, signs the
unsigned APK, runs `apksigner verify --print-certs` and compares against the
independent pinned certificate before releasing `app-prd.apk`. Ordinary
branch pushes and UI debug builds cannot run the prd signing job.

## Server rollout and verification

Deploy the updated Dokploy image and migration `0031_prd_release_feeds.sql`.
For non-container installs put `apksigner` and its Java runtime on the server
service's PATH. The signing **key is never installed on the server**.
The migration adds missing GitHub feeds, preserving existing assignments and
previously flagged launchers. It does not assign the browser to any devices.
In **Apps**, confirm the enabled fork rows, click **Check now** or wait for the
hourly poll. With no public authorized release yet there is nothing to approve.

For the first release, review the pending package (`com.kidslauncher.mdm` or
`com.kidsmdm.browser`), version and access requests, then publish. The server
checks the exact `app-prd.apk` asset, release tag/versionName, package, pinned
signer, actual APK signature and strictly increasing versionCode at promotion.
Approval cannot override these fork checks. If another launcher row is flagged,
switch the flag to the verified fork row before rollout and disable the old
update source if no longer needed. In **Settings → Provisioning** set the public
pin above, keep the external URL blank and use exactly one enabled launcher.
Check the device's installed versionCode after the next sync. Don't use the
generic GitHub row for an upstream project as a substitute for these feeds.
