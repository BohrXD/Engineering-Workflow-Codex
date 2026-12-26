"""Print proposed GitHub metadata. Only --apply on an approved admin host makes requests."""
import argparse
import json
from pathlib import Path
import subprocess

REPO = "BohrXD/Engineering-Workflow-Codex"
ID = 1512546798
API = "repos/" + REPO


def current():
    data = json.loads(subprocess.check_output(["gh", "api", "--hostname", "github.com", API]))
    if (data["id"] != ID or data["full_name"] != REPO or data["fork"] or data["private"]
            or data["permissions"]["admin"] is not True):
        raise SystemExit("Expected the public EW repository and authorized administrator.")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    raw = Path(__file__).with_name("about.json").read_bytes()
    proposal = json.loads(raw)
    if proposal["repository"] != REPO or proposal["repositoryId"] != ID:
        raise SystemExit("Wrong repository")
    if not args.apply:
        print(raw.decode(), end="")
        return
    before = current()
    topics = set(proposal["topics"]) | set(before["topics"])
    if len(topics) > 20:
        raise SystemExit("Topic limit would be exceeded.")
    description = proposal["description"]
    if before["description"] == description and set(before["topics"]) == topics:
        return
    options = ["--description", description]
    for topic in sorted(topics - set(before["topics"])):
        options.extend(["--add-topic", topic])
    subprocess.run(["gh", "repo", "edit", "github.com/" + REPO, *options], check=True)
    after = current()
    if after["description"] != description or set(after["topics"]) != topics:
        raise SystemExit("Metadata changed concurrently or incomplete. Check before retry.")
    print("Description and topics verified.")


if __name__ == "__main__":
    main()
