// The Vite dev server window/scripts/mock-shots.sh runs for Safe 0.5.3's page
// (app/, the dev mock at /?mock=1): the app's own config with its root set to
// app/ and file watching and HMR off. A file written anywhere in the tree
// while shots were taken made Vite reload the page in the middle of a shot
// (Komble's and ewe Settings' lesson). Run it from app/ with app/'s Vite:
//   node app/node_modules/vite/bin/vite.js --config window/scripts/vite.mock.config.mjs
import { fileURLToPath, URL } from "node:url";
import base from "../../app/vite.config.js";

export default {
  ...base,
  root: fileURLToPath(new URL("../../app", import.meta.url)),
  server: { ...base.server, port: undefined, strictPort: true, watch: null, hmr: false }
};
