---
name: github-release-via-repo-apk
description: >-
  Publishes Android APK releases to GitHub when direct binary asset uploads to
  uploads.github.com fail with HTTP 401 in remote environments. Use when asked
  to cut a GitHub Release and upload an APK via git and gh CLI.
---

# Publish GitHub Release APK via Repository `releases/` Folder

In remote environments where `github.com` (git push) and `api.github.com` (`gh`)
work but `uploads.github.com` returns `HTTP 401: Bad credentials` (which rolls
back `gh release create ... <file>`):

1. Ensure `.gitignore` excludes general APKs while allowing `releases/`:
   ```gitignore
   *.apk
   !releases/*.apk
   ```
2. Copy the verified release APK into `releases/<AppName>-v<version>.apk` and
   compute exact size and checksum:
   ```bash
   stat -c%s releases/<AppName>-v<version>.apk
   sha256sum releases/<AppName>-v<version>.apk
   ```
3. Commit `releases/<AppName>-v<version>.apk` (plus release docs/code), push
   `main`, and create + push an annotated tag:
   ```bash
   git tag -a v<version> -m "Release v<version>"
   git push origin main v<version>
   ```
4. Create the GitHub Release **without** attaching the binary file via `gh`,
   linking directly to the committed raw URL (`https://github.com/<owner>/<repo>/raw/main/releases/<AppName>-v<version>.apk`) and listing exact bytes + SHA-256 in the notes:
   ```bash
   gh release create v<version> --title "v<version>" --notes-file /tmp/release_notes.md
   ```
5. Do **not** run interactive `gh auth login` to work around `uploads.github.com`.
   Tell the user transparently that the APK is committed in `releases/` and
   linked in the release notes, and that they can optionally drag-and-drop it
   into GitHub's Release Assets UI if desired.
