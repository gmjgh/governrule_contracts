import { describe, expect, it } from "vitest";
import { castBallot, checkBallot, encodeBallot, encryptedSum, hybridSchemes, initWasm, LweScheme, schemes } from "../src/index.js";

// Review 4: a ballot that does not decode must be refused with an error the tally can skip, never a trap that
// leaves the WebAssembly instance broken.
describe("malformed ballots", () => {
  for (const scheme of [schemes.dev, hybridSchemes.dev]) {
    it(`${scheme.id}: checkBallot refuses junk and the wrong candidate count`, () => {
      const setup = scheme.newSetup();
      const k = scheme.keygenShare(setup, 2);
      const pk = scheme.combinePublicShares([k.public]);
      const good = castBallot(scheme, pk, 2, 1);
      expect(checkBallot(scheme.id, good, 2)).toBeNull();
      expect(checkBallot(scheme.id, good, 3)).not.toBeNull();
      expect(checkBallot(scheme.id, encodeBallot(scheme.id, new Uint8Array([0xff, 0xff, 0xff, 0xff, 1, 2])), 2)).not.toBeNull();
      expect(checkBallot(scheme.id, new Uint8Array([1, 2, 3]), 2)).not.toBeNull();
      expect(checkBallot("lwe-regev-v1:other", good, 2)).not.toBeNull();
    });
  }

  it("the WebAssembly tally refuses junk with an error and keeps working after thousands of refusals", async () => {
    const w = await initWasm();
    const scheme = schemes.dev;
    const pk = scheme.combinePublicShares([scheme.keygenShare(scheme.newSetup(), 2).public]);
    const good = castBallot(scheme, pk, 2, 0);
    const junk = new Uint8Array([0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    for (let i = 0; i < 3000; i++) expect(() => w.tallyAdd((scheme as LweScheme).params, null, junk, 1n)).toThrow();
    expect(encryptedSum(scheme.id, [{ ballot: good, weight: 5n }]).length).toBeGreaterThan(0);
  });
});
