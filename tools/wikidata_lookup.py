#!/usr/bin/env python3
"""Look up organisation facts on Wikidata to help maintainers review the
jurisdiction dataset. This script is a review aid only: every value it prints
must be checked by a person before it goes into data/jurisdiction/.

Usage: python tools/wikidata_lookup.py "Hugging Face" "Mistral AI" ...
       python tools/wikidata_lookup.py --qid Q1234 ...
"""
import json
import sys
import urllib.parse
import urllib.request

API = "https://www.wikidata.org/w/api.php"
UA = "unplugcheck-dataset-review/0.1 (https://github.com/; maintainer review script)"


def _get(params):
    url = API + "?" + urllib.parse.urlencode({**params, "format": "json"})
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def label(qid):
    d = _get({"action": "wbgetentities", "ids": qid, "props": "labels", "languages": "en"})
    return d["entities"][qid].get("labels", {}).get("en", {}).get("value", qid)


def claim_ids(ent, prop):
    out = []
    for c in ent.get("claims", {}).get(prop, []):
        dv = c.get("mainsnak", {}).get("datavalue", {}).get("value")
        if isinstance(dv, dict) and "id" in dv:
            out.append(dv["id"])
        elif isinstance(dv, str):
            out.append(dv)
    return out


def describe(qid):
    ent = _get({"action": "wbgetentities", "ids": qid})["entities"][qid]
    res = {
        "qid": qid,
        "label": ent.get("labels", {}).get("en", {}).get("value"),
        "description": ent.get("descriptions", {}).get("en", {}).get("value"),
        "url": f"https://www.wikidata.org/wiki/{qid}",
    }
    for prop, name in (("P17", "country"), ("P159", "headquarters"), ("P749", "parent_org"), ("P127", "owned_by")):
        ids = claim_ids(ent, prop)
        res[name] = [f"{label(i)} ({i})" for i in ids]
    hq_countries = []
    for hq in claim_ids(ent, "P159"):
        hq_ent = _get({"action": "wbgetentities", "ids": hq, "props": "claims"})["entities"][hq]
        hq_countries += [f"{label(i)} ({i})" for i in claim_ids(hq_ent, "P17")]
    res["headquarters_country"] = hq_countries
    res["official_website"] = claim_ids(ent, "P856")
    return res


def main(argv):
    if argv and argv[0] == "--qid":
        qids = argv[1:]
    else:
        qids = []
        for name in argv:
            hits = _get({"action": "wbsearchentities", "search": name, "language": "en", "type": "item", "limit": 1})
            if hits.get("search"):
                qids.append(hits["search"][0]["id"])
            else:
                print(json.dumps({"search": name, "result": None}))
    for q in qids:
        print(json.dumps(describe(q), ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1:])
