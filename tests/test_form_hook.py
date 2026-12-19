"""Behaviour of the feed form hook (appserver/static/js/build/custom/
feed_form_hook.js), run with Node.js against a model of UCC's state updates
(skipped when ``node`` is not installed)."""

import json
import os
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(os.path.dirname(HERE), "licoryx_taxii", "package", "appserver", "static",
                    "js", "build", "custom", "feed_form_hook.js")

# Models BaseFormView.handleChange of UCC 6.x: every field that lists the
# changed field in its dependencies gets dependencyValues built from the
# *previous* state and value null; then the hook's onChange runs.
HARNESS = r"""
const src = require('fs').readFileSync(process.argv[1], 'utf8')
    .replace(/export default FeedFormHook;\s*$/, 'module.exports = FeedFormHook;');
const m = { exports: {} };
new Function('module', 'exports', src)(m, m.exports);
const Hook = m.exports;
const deps = {
    api_root: ['url', 'account', 'taxii_version', 'use_proxy'],
    collection: ['url', 'account', 'taxii_version', 'use_proxy', 'api_root'],
};
const field = (value) => ({ value, display: true, error: false });
let state = { data: {
    url: field('https://h/taxii2/'), account: field('old_cred'), taxii_version: field('auto'),
    use_proxy: field(0), api_root: field('https://h/api2/'), collection: field('C2'),
}};
const util = { setState: (fn) => { state = fn(state); } };
const hook = new Hook({}, 'taxii2_feed', state, 'edit', util);
function change(name, value) {
    const prev = state;
    const data = { ...prev.data };
    Object.keys(deps).forEach((dep) => {
        if (deps[dep].indexOf(name) === -1) return;
        const dv = {};
        deps[dep].forEach((d) => { dv[d] = d === name ? value : prev.data[d].value; });
        data[dep] = { ...data[dep], dependencyValues: dv, value: null };
    });
    data[name] = { ...data[name], value };
    state = { ...prev, data };
    hook.onChange(name, value, state);
}
const snap = () => ({
    api_root: state.data.api_root.value, collection: state.data.collection.value,
    coll_deps: state.data.collection.dependencyValues || null,
});
const out = {};
change('account', 'new_cred'); out.account = snap();
change('use_proxy', 1); out.use_proxy = snap();
change('taxii_version', '2.1'); out.version = snap();
change('api_root', 'https://h/api1/'); out.api_root = snap();
change('collection', 'C1'); out.collection = snap();
change('url', 'https://h/taxii/'); out.url = snap();
change('account', 'third'); out.after_url = snap();
console.log(JSON.stringify(out));
"""


@pytest.fixture(scope="module")
def trace():
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    out = subprocess.check_output([node, "-e", HARNESS, HOOK], timeout=60)
    return json.loads(out.decode("utf-8"))


def test_credential_version_and_proxy_changes_keep_choices(trace):
    for step in ("account", "use_proxy", "version"):
        assert trace[step]["api_root"] == "https://h/api2/"
        assert trace[step]["collection"] == "C2"
    # the lists are still refreshed with the new settings
    assert trace["account"]["coll_deps"]["account"] == "new_cred"
    assert trace["version"]["coll_deps"]["taxii_version"] == "2.1"
    assert trace["version"]["coll_deps"]["api_root"] == "https://h/api2/"


def test_api_root_change_resets_collection_only(trace):
    assert trace["api_root"]["api_root"] == "https://h/api1/"
    assert trace["api_root"]["collection"] is None
    assert trace["collection"]["collection"] == "C1"


def test_url_change_clears_both_and_collection_list_follows_blank_root(trace):
    assert trace["url"]["api_root"] is None and trace["url"]["collection"] is None
    # UCC would still send the API root chosen for the previous URL
    assert trace["url"]["coll_deps"]["api_root"] is None
    assert trace["url"]["coll_deps"]["url"] == "https://h/taxii/"
    # nothing to restore after the URL change
    assert trace["after_url"]["api_root"] is None
    assert trace["after_url"]["collection"] is None
