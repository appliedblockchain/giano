## 1. wallet-api

- [x] 1.1 Add `memberInvites.fingerprintCheck`, on by default and kept by a PATCH that does not name it. Verify with
  `platform-tenants.test.ts`
- [x] 1.2 Return it from `/v1/me` and the invite status, and regenerate the OpenAPI document. Verify with
  `member-invites.test.ts` and `openapi:check`

## 2. Packages

- [x] 2.1 Read it in wallet-core, on when absent. Verify with `management.test.ts`
- [x] 2.2 Add `fingerprintCheck` and the second warning to the kit's flows. Verify with `controller.test.ts`, level 0 included

## 3. Screens

- [x] 3.1 Hide the fingerprint from the member and the admin when it is off. Verify in `member-invites.spec.ts`
- [x] 3.2 Add the option and its risk to the console. Verify in `platform-console.spec.ts`

## 4. Docs and release

- [x] 4.1 Describe the option and its risk in the integration guide and the management requirements
- [x] 4.2 Add a changeset
