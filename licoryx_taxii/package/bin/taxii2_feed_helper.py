"""UCC ``inputHelperModule`` for the ``taxii2_feed`` modular input.

The UCC-generated ``bin/taxii2_feed.py`` (``smi.Script``) delegates to
:func:`validate_input` (external validation when a feed is created/edited)
and :func:`stream_events` (one poll cycle of every configured feed per
invocation; splunkd re-runs the script every ``interval`` seconds).

For each feed :func:`stream_events`:

* reads the credential from Splunk's credential manager (storage/passwords,
  through ``taxii2_common.config.build_client``) and the optional proxy;
* runs :class:`taxii2_common.feed_runner.FeedRunner`, which pages through the
  TAXII collection from the KV-store checkpoint and writes each STIX object as
  one JSON event (sourcetype ``taxii2:stix``);
* logs to ``$SPLUNK_HOME/var/log/splunk/licoryx_taxii_taxii2_feed.log`` with
  ``key=value`` pairs (``feed=... action=poll status=...``) that the
  troubleshooting dashboard and the "TAXII2 - Feed Errors" alert search.

A failing feed never stops the others.  Secrets are never logged.
"""

import import_declare_test  # noqa: F401  (puts lib/ on sys.path; must be first)

import logging
import time

from splunklib import modularinput as smi

from taxii2_common import INPUT_TYPE, SOURCETYPE
from taxii2_common import config
from taxii2_common.checkpoint import FeedCheckpoint
from taxii2_common.client import TaxiiError
from taxii2_common.feed_runner import FeedRunner, kv, record_failure

LOGGER_NAME = "licoryx_taxii_taxii2_feed"


def _get_logger(session_key=None):
    """Return the add-on logger (file ``licoryx_taxii_taxii2_feed.log``) with
    the level from Configuration > Logging."""
    try:
        from solnlib import log

        logger = log.Logs().get_logger(LOGGER_NAME)
    except Exception:  # noqa: BLE001 - outside Splunk (should not happen)
        logger = logging.getLogger(LOGGER_NAME)
    if session_key:
        level_name = config.get_log_level(session_key)
        logger.setLevel(getattr(logging, level_name, logging.INFO))
    return logger


def _solnlib_log():
    try:
        from solnlib import log

        return log
    except Exception:  # noqa: BLE001
        return None


def validate_input(definition):
    """External validation of a feed's parameters.

    Raises ``ValueError`` (shown to the user by splunkd / the UCC UI) listing
    every problem found.  The credential is checked for existence when a
    session key is available; network access is not attempted here -- use
    ``| taxii2test`` for a full connection test.
    """
    params = dict(getattr(definition, "parameters", None) or {})
    errors = config.validate_feed(params)

    account = (params.get("account") or "").strip()
    session_key = (getattr(definition, "metadata", None) or {}).get("session_key")
    if account and session_key and not errors:
        try:
            config.build_auth(config.get_account(session_key, account))
        except TaxiiError as exc:
            errors.append("{0}. {1}".format(exc.message, exc.hint or "").strip())
        except Exception:  # noqa: BLE001 - do not block saving on lookup problems
            pass

    if errors:
        raise ValueError(" ".join(errors))


def _make_writer(event_writer, stanza_name, counter):
    """Return a FeedRunner writer that emits ``smi.Event`` objects."""

    def write(event):
        event_time = event.get("time")
        event_writer.write_event(smi.Event(
            data=event["data"],
            stanza=stanza_name,
            time="%.3f" % event_time if event_time is not None else None,
            source=event.get("source"),
            sourcetype=event.get("sourcetype") or SOURCETYPE,
            index=event.get("index") or None,
            host=event.get("host") or None,
            done=True,
            unbroken=True,
        ))
        counter[0] += 1

    return write


def _run_feed(stanza_name, item, session_key, server_uri, event_writer, logger):
    """Run one poll cycle of one feed; never raises."""
    feed_name = stanza_name.split("://", 1)[-1]
    feed = dict(item or {})
    feed["name"] = feed_name
    log = _solnlib_log()
    full_name = "{0}://{1}".format(INPUT_TYPE, feed_name)
    if log is not None:
        try:
            log.modular_input_start(logger, full_name)
        except Exception:  # noqa: BLE001
            pass

    counter = [0]
    checkpoint = FeedCheckpoint(session_key=session_key, server_uri=server_uri)
    try:
        try:
            client = config.build_client(session_key, feed, logger=logger)
        except Exception as exc:  # noqa: BLE001 - bad configuration
            record_failure(feed_name, feed, checkpoint, logger, exc)
            return
        runner = FeedRunner(feed_name, feed, client, checkpoint,
                            _make_writer(event_writer, stanza_name, counter), logger)
        runner.run()
    except Exception as exc:  # noqa: BLE001 - last line of defence
        logger.error("%s error=\"%s\"", kv(feed=feed_name, action="poll", status="error"),
                     "{0}: {1}".format(exc.__class__.__name__, exc).replace('"', "'"))
    finally:
        if log is not None:
            try:
                if counter[0]:
                    meta = config.feed_meta(feed)
                    log.events_ingested(logger, full_name, SOURCETYPE, counter[0],
                                        meta.get("index") or "default",
                                        account=meta.get("account"))
                log.modular_input_end(logger, full_name)
            except Exception:  # noqa: BLE001
                pass


def stream_events(inputs, event_writer):
    """Poll every configured feed once (one failing feed never stops the others)."""
    metadata = getattr(inputs, "metadata", None) or {}
    session_key = metadata.get("session_key")
    server_uri = metadata.get("server_uri")
    logger = _get_logger(session_key)
    started = time.time()
    feeds = list((getattr(inputs, "inputs", None) or {}).items())
    for stanza_name, item in feeds:
        _run_feed(stanza_name, item, session_key, server_uri, event_writer, logger)
    logger.debug("%s", kv(action="stream_events", feeds=len(feeds),
                          duration_ms=int((time.time() - started) * 1000)))
