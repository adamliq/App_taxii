TA-taxii2 - TAXII 2 Threat Intelligence Feeds for Splunk Cloud
==============================================================

Version 1.0.0

Collects STIX 2.x objects from TAXII 2.0 and 2.1 servers and indexes each
object as a JSON event (sourcetype taxii2:stix), modelled on the Splunk
Enterprise Security Threat Intelligence Framework (TIF) TAXII feed.

Create
  * Configuration > Credentials: username/password, API key header or bearer
    token, optional client certificate/key (mutual TLS) and extra CA
    certificates. Secrets are stored encrypted in Splunk's credential manager
    (storage/passwords), never in clear text in .conf files.
  * Configuration > Proxy / Logging.
  * Inputs > Create New Input > TAXII 2 Feed: URL (discovery or API root),
    collection (id or title), interval, initial lookback, weight, index.

Read
  * Scheduled polling with paging and a KV store checkpoint per feed.
  * | taxii2discover, | taxii2collections, | taxii2fetch browse a server
    without indexing anything.

Troubleshoot
  * | taxii2test feed=<name>  step-by-step connection diagnostic
    (configuration, DNS, TLS, discovery, API root, authentication,
    collections, collection, objects, checkpoint).
  * | taxii2feeds             per-feed health (ok / stale / error / never_run).
  * | taxii2reset feed=<name> reset or move a feed's checkpoint.
  * "TAXII 2 Troubleshooting" dashboard and logs in
    $SPLUNK_HOME/var/log/splunk/ta_taxii2_*.log
    (search: index=_internal source=*ta_taxii2*).

Requirements
  * Splunk Enterprise / Splunk Cloud Platform 9.x or later, Python 3.
  * HTTPS access from the Splunk instance running the inputs to the TAXII
    server (or an HTTP CONNECT proxy). TLS certificate verification is always
    enabled.

License: Apache License 2.0 (see LICENSES/LICENSE.txt).
