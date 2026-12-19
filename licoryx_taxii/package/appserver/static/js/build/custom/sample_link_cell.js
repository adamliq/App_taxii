/*
 * "Sample" column of the Inputs table (UCC custom cell, globalConfig.json:
 * pages.inputs.table.header {"field": "sample_link", "customCell":
 * {"type": "external", "src": "sample_link_cell"}}).
 *
 * UCC 6.6 creates it as new SampleLinkCell(globalConfig, serviceName, el,
 * row, field) and calls render() on every render of the cell.  It shows a
 * "Get sample" link to the "TAXII 2 Feed Sample" dashboard with the feed
 * preselected:  /<locale>/app/licoryx_taxii/taxii2_sample?form.feed=<name>
 * (the dashboard runs | taxii2fetch: read only, nothing is indexed, the
 * checkpoint is not touched).  Plain DOM; the feed name is URL-encoded and
 * only ever written with textContent / href.
 */

const APP = 'licoryx_taxii';
const VIEW = 'taxii2_sample';

function samplePageUrl(name) {
    const path = (window.location && window.location.pathname) || '';
    const match = /^(.*?)\/app\//.exec(path);
    const prefix = match ? match[1] : '';
    return prefix + '/app/' + APP + '/' + VIEW + '?form.feed=' + encodeURIComponent(name);
}

class SampleLinkCell {
    constructor(globalConfig, serviceName, el, row, field) {
        this.el = el;
        this.row = row || {};
        this.field = field;
        this.serviceName = serviceName;
    }

    render() {
        const el = this.el;
        if (!el) {
            return this;
        }
        while (el.firstChild) {
            el.removeChild(el.firstChild);
        }
        const name = String(this.row.name || '');
        if (!name) {
            return this;
        }
        const link = document.createElement('a');
        link.href = samplePageUrl(name);
        link.textContent = 'Get sample';
        link.title = 'Show a sample of the objects of ' + name + ' (nothing is indexed)';
        link.setAttribute('data-test', 'taxii2-sample-link');
        link.addEventListener('click', (event) => event.stopPropagation());
        el.appendChild(link);
        return this;
    }
}

export default SampleLinkCell;
