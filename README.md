# Sveltia CMS Additions on Cloudflare Workers

This repository deploys [Sveltia CMS Additions](https://github.com/sveltia/sveltia-cms-additions) to Cloudflare Workers. The code comes from the `@sveltia/cms-additions` npm package, with one addition of our own: [approval](#approval).

See the [setup guide](https://github.com/sveltia/sveltia-cms-additions/blob/main/docs/setup.md) for connecting the CMS and the first-run wizard.

## Approval

The service gives editors and admins the same GitHub token, which can write to every branch. `src/approval.js` sits in front of it so that editors submit and admins publish:

- Only an admin gets the GitHub token. Everyone else gets a sealed copy that only this Worker can open.
- The CMS sends its GitHub requests to `/gh` (`api_root` in the CMS configuration). With a sealed token, `/gh` allows reading, and writing content files to `cms/*` branches and their pull requests. It refuses everything else, such as merging or writing to `main`.
- An admin can’t merge a pull request from the CMS if it changes anything besides content.

The seal is derived from `ADMIN_SECRET`, so there is nothing else to set.

The list of allowed requests matches what Sveltia CMS sends. After updating the CMS on the website or this service, run `npm test`, then save, submit and publish an entry with one account of each kind.

## Dependencies

This repository uses [pnpm](https://pnpm.io/). `pnpm-lock.yaml` records the exact version of every dependency, so a deployment installs the same code until you change it: keep it in the repository. `pnpm-workspace.yaml` limits which dependencies may run install scripts, and holds back releases that are less than a day old, except Sveltia’s own.

## Updating

Dependabot opens a pull request when a new version is released. Merge it, and Workers Builds deploys the update. You can also change the version of `@sveltia/cms-additions` in `package.json` yourself, then run `pnpm install` and commit `pnpm-lock.yaml` too: a build that installs with a frozen lockfile fails if the two don’t match.

Don’t change `wrangler.jsonc` unless the release notes ask you to. There are two exceptions. One is `name`, before the first deploy, when you deploy more than one copy to the same Cloudflare account: two Workers with the same name are one Worker. The other is the `send_email` binding for [signing in with a link sent by email](https://github.com/sveltia/sveltia-cms-additions/blob/main/docs/setup.md#signing-in-with-a-link-sent-by-email). To serve several sites, you can also use [tenants](https://github.com/sveltia/sveltia-cms-additions/blob/main/docs/setup.md#several-sites-on-one-worker) in a single Worker.
