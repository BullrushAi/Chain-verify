# Vendored Aptria proof-broker core (P05f(a), Kraken C20)

These ten files are copied from the Aptria repository (`BenStoneAI/Master-Aptria-Accounting-Build`),
`apps/proof-broker/src/`, at commit `aab59b4dc0ccac98e1d6971c7475b492882b2c5d` (codex `ce02b58de`
plus the P05f(b) User-Agent commit). Eight are byte-identical (git blob ids equal the blobs at
that commit). Two carry a one-line host-compile adaptation, listed below. `VENDORED.sha256` pins
the sha256 of every host file and of its upstream original (`upstream=`). `core-vendor.spec.ts`
fails if any file changes, appears or disappears, and undoes the adaptation to check the result
against the upstream hash, so the copy is provably upstream plus exactly this patch.

## Host-compile adaptation

`apps/api/tsconfig.json` compiles with `strict: false`, where `x === null` does not narrow an
`unknown`, so `return value` after `value === null || typeof value === "boolean"` is TS2322. The
combined test is split; behaviour is identical (null still returns null):

    canonical.ts toJsonValue:
      -  if (value === null || typeof value === "boolean" || typeof value === "string") return value;
      +  if (value === null) return null;
      +  if (typeof value === "boolean" || typeof value === "string") return value;
    products.ts checkGenericObject:
      -    if (node === null || typeof node === "boolean") return node;
      +    if (node === null) return null;
      +    if (typeof node === "boolean") return node;

The same change should go upstream to the Aptria repo so the copies converge.

Do not edit them here. A change belongs in the Aptria repository first, then a fresh copy and a
new manifest line in the same commit. Host-specific behaviour lives outside `core/`
(`binding-registry.ts`, `broker-stores.ts`, `aptria-broker.service.ts`, ...).

`.gitattributes` marks the directory `-text` so a Windows checkout with `core.autocrlf=true`
keeps the exact LF bytes the manifest pins.

## CommonJS to ESM

The standalone broker builds as CommonJS (`"type": "commonjs"`); `chain-verify-api` is ESM
(`"type": "module"`, NodeNext). No source change is needed: the files already use ESM `import`
syntax with explicit `.js` relative specifiers and `node:` built-ins only, use no `require`,
`__dirname`, `__filename` or `module.exports`, and have no default exports. The same text
therefore compiles under the host's `tsconfig.json` to ES modules. `products.ts` still declares
the standalone `CHAIN_VERIFY_ORIGIN` and `PRODUCT_ROUTES`; the in-host broker makes no outbound
call and does not use them.
