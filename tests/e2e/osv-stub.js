// Preloaded into the Verdaccio child process (node --require): sends the plugin's OSV calls
// to the test's stub server at OSV_STUB_URL instead of the network.
const realFetch = global.fetch;

global.fetch = (input, init) => String(input?.url ?? input).startsWith('https://api.osv.dev/')
    ? realFetch(process.env.OSV_STUB_URL, init)
    : realFetch(input, init);
