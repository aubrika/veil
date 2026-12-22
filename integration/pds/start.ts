// Starts a local PLC directory and the reference PDS, prints their URLs as
// one JSON line, and runs until killed. Used by the Veil integration test:
//   VEIL_PDS_URL=<pds> cargo test -p veil-client --test pds -- --ignored
import { TestNetworkNoAppView } from '@atproto/dev-env';

const network = await TestNetworkNoAppView.create({});
console.log(JSON.stringify({ pds: network.pds.url, plc: network.plc.url }));
const stop = async (): Promise<void> => {
  await network.close();
  process.exit(0);
};
process.on('SIGTERM', () => void stop());
process.on('SIGINT', () => void stop());
// Keep the process alive until one of the signals above arrives.
setInterval(() => {}, 1 << 30);
