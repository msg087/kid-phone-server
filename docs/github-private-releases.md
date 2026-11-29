# Private GitHub Releases

The server can acquire APK release assets from selected private GitHub repositories.
This is optional: public repositories continue to work without any GitHub credential.

1. Create a **fine-grained personal access token** in GitHub, restrict its repository
   access to exactly the repositories this server may read, and grant **Contents:
   Read-only**. GitHub provides Metadata read access automatically.
2. Put the token in a root-owned secret file outside the repository and database,
   readable only by the server's service account (for example, mode `0440` with
   that account's group), then set `GITHUB_RELEASE_TOKEN_PATH` to that file. In
   a container, mount it as a read-only secret readable by UID `10001`.
   `GITHUB_RELEASE_TOKEN` is available only for local development where a mounted
   secret is impractical.
3. Add the repository as the normal `owner/repository` GitHub app source. The
   server uses `GET /repos/{owner}/{repo}/releases` and then
   `GET /repos/{owner}/{repo}/releases/assets/{asset_id}` with
   `Accept: application/octet-stream`. It does not use `browser_download_url`
   for private acquisition.

GitHub's [release-asset API documentation](https://docs.github.com/en/rest/releases/assets#get-a-release-asset)
requires clients to handle either a direct `200` response or a `302` redirect
when requesting `application/octet-stream`. GitHub's asset API can return bytes
directly or redirect to its temporary CDN URL.
The token is sent only to `https://api.github.com`; redirects must be HTTPS and on
GitHub's release CDN allowlist, resolve only to public IP addresses, and receive no
Authorization header. Relative, local/private-address, untrusted-host, and
over-limit redirects are rejected. Redirects are limited to three. APK downloads
are streamed, capped at 4 GB, and have a 30-minute transfer deadline; metadata
requests retain a separate 15-second deadline.

For private repositories, phones never receive GitHub's temporary asset URL. They
download the server's verified, immutable cached bytes through their ordinary
scoped server-download endpoint. The server first verifies APK signing, package,
version and immutable hashes through the existing release flow; failed GitHub
checks leave the previously published release selected.

Rotate a token by creating a replacement with the same least-privilege repository
selection, atomically replacing the mounted secret, and restarting the server.
Revoke the old token in GitHub after a successful check. Never paste a token into
the admin UI, `.env.example`, logs, issue reports, or a database.
