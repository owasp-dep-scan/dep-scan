// Unpacks container image layers the way cdxgen's docker manager does:
// x() extracts a layer into a directory, t() lists a layer to apply its
// whiteout entries, and Parser reads the entries of a .crate stream.
import { createReadStream } from "node:fs";
import { pipeline } from "node:stream/promises";

import { Parser, t as listTar, x } from "tar";

const handleTarWarning = (code, message) => {
  console.warn(`tar warning ${code}: ${message}`);
};

export async function extractLayer(layerPath, dir) {
  await pipeline(
    createReadStream(layerPath),
    x({
      sync: false,
      preserveOwner: false,
      noMtime: true,
      noChmod: true,
      strict: true,
      C: dir,
      portable: true,
      unlink: true,
      onwarn: handleTarWarning,
      filter: (path) => !path.includes(".."),
    }),
  );
}

export async function listWhiteouts(layerPath) {
  const whiteouts = [];
  await listTar({
    file: layerPath,
    strict: false,
    onReadEntry: (entry) => {
      if (entry.path.includes(".wh.")) {
        whiteouts.push(entry.path);
      }
      entry.resume();
    },
  });
  return whiteouts;
}

export function readCrateEntries(stream) {
  return new Promise((resolve, reject) => {
    const names = [];
    const parser = new Parser({
      onReadEntry: (entry) => {
        names.push(entry.path);
        entry.resume();
      },
    });
    parser.on("end", () => resolve(names));
    parser.on("error", reject);
    stream.pipe(parser);
  });
}

if (process.argv[2]) {
  await extractLayer(process.argv[2], process.argv[3] || ".");
  console.log(await listWhiteouts(process.argv[2]));
}
