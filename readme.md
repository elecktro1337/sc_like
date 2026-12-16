# SC Like

<img width="603" height="411" alt="SC Like command-line interface" src="https://github.com/user-attachments/assets/7075cc8f-ac71-4ed8-ac74-ba55c0503d5f" />

**SC Like** is a command-line tool that searches SoundCloud for tracks listed in `tracks.txt` and likes the matches. It caches search results and saves its progress so you can resume an interrupted run.

## Use cases

- Like tracks from a text list, for example when moving a music library from another service.
- Resume after an error or after closing the program.
- Reuse cached matches to avoid repeated API searches.

## How it works

1. Sign in to SoundCloud through your SoundCloud app using OAuth 2.1 Authorization Code with PKCE.
2. Read the track list from `tracks.txt`.
3. Search SoundCloud for each track and cache the matches locally.
4. Like the matched tracks.
5. On a later run, choose whether to reuse the cache, resume from the last saved position, or start over.

## SoundCloud limits

- The API returns **HTTP 429 Too Many Requests** when it rate-limits actions such as likes. [SoundCloud API rate limits](https://developers.soundcloud.com/docs/api/rate-limits.html)
- SoundCloud applies daily limits to likes and may temporarily restrict accounts for suspicious activity. [SoundCloud's guide to liking tracks or playlists](https://help.soundcloud.com/hc/en-us/articles/115003568968-Liking-tracks-or-playlists)
- SoundCloud may reverse likes or follows if it flags suspicious activity.

If the API returns HTTP 429 while liking a track, SC Like saves its progress and stops immediately. You can resume later.

## `tracks.txt` format

Place `tracks.txt` in the project directory. Put one track on each line using the `Artist - Title` format.

```text
Linkin Park - Somewhere I Belong
Daft Punk - Harder Better Faster Stronger
```

Lines starting with `#` are treated as comments.

## Local data and cache

The tool stores its local data in `data/`.

- `data/configs/*.json` stores configuration profiles with `client_id`, `client_secret`, and `redirect_uri`.
- `data/tokens.json` stores OAuth access and refresh tokens.
- `data/found_tracks.json` caches matched tracks for the liking step.
- `data/state_search.json` records where to resume searching.
- `data/state_likes.json` records which tracks have been processed.
- `data/not_found.txt` lists entries from `tracks.txt` that could not be matched.
- `data/errors.log` contains API responses and error messages.

## Search and like behavior

### Search

The tool reads `tracks.txt` and uses the track title and artist to pick the best match. It saves matches as it goes and can resume using `data/state_search.json`.

### Likes

For each matched track, the tool checks `data/state_likes.json` and skips tracks it already processed. It checks whether the track is already liked when possible, applies the like if needed, and records the result. An HTTP 429 response saves the current progress and ends the run.

## Installation

### 1. Install Node.js LTS

Use the [official Node.js downloads](https://nodejs.org/en/download) for the current LTS release. [npm's installation guide](https://docs.npmjs.com/downloading-and-installing-node-js-and-npm/)

#### Windows

Install the LTS `.msi`, reopen your terminal, and check both versions.

```powershell
node -v
npm -v
```

#### macOS

Use the official installer or install Node.js with Homebrew.

```bash
brew install node
```

#### Linux

Use your distribution's package manager or install the LTS release with `nvm`.

```bash
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.4/install.sh | bash
# Restart your shell before continuing.
nvm install --lts
node -v
npm -v
```

### 2. Install SC Like

```bash
git clone https://github.com/elecktro1337/sc_like
cd sc_like
npm i
```

## Register a SoundCloud app

SC Like uses a registered SoundCloud app and OAuth 2.1 to act on your behalf. [SoundCloud developer documentation](https://developers.soundcloud.com/docs), [OAuth 2.1 migration guide](https://developers.soundcloud.com/blog/oauth-migration/)

1. Register an app in the [SoundCloud developer portal](https://soundcloud.com/you/apps).
2. Copy the `client_id` and `client_secret`.
3. Set the redirect URI. It must match the value you enter in SC Like exactly. You can use this local callback URL.

   ```text
   http://127.0.0.1:53682/callback
   ```

4. Save the app settings.

## Run

Prepare `tracks.txt`, then run this command from the project directory.

```bash
npm run start
```

SC Like prompts you to load an existing configuration or create a new one. You can reuse the cached matches to apply likes, resume from the last saved position, or start over.

## Troubleshooting

### HTTP 429 while liking a track

Wait for the rate limit to clear before resuming. SC Like saves the last successful position. Reduce manual and automated liking activity in the meantime, and check whether a VPN, proxy, or frequent IP changes might be triggering account checks.

### Likes disappear or SoundCloud reports suspicious activity

Pause activity for 24 to 72 hours and review your SoundCloud sign-ins. If you suspect unauthorized access, sign out of other sessions and change your password.
