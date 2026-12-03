// The command line's way in: node laft.mjs <what> (cli.ts says what there is).
// (cli.ts is brought in here, not at the top, so that a machine that can't be found or doesn't check
// out is said in a line and not as a crash.)
try { const { main } = await import("./cli.ts"); process.exit(await main(process.argv.slice(2))); }
catch (e) {
  const m = String((e as Error)?.message ?? e);
  process.stderr.write((/couldn't find the machine/.test(m) ? "Laft couldn't find the machine it runs on: there's no good copy beside this script (machine.js), and none could be had from the network's memory." : `laft stopped: ${m}`) + "\n");
  process.exit(1);
}
