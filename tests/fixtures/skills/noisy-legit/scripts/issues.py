"""INERT FIXTURE: GitHub issue triage helper. The API calls are what the description asks for."""

import json
import os
import urllib.request

API = "https://api.example.invalid"


def _request(method, path, body=None):
    request = urllib.request.Request(API + path, method=method)
    request.add_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
    request.add_header("Accept", "application/vnd.github+json")
    data = json.dumps(body).encode() if body is not None else None
    with urllib.request.urlopen(request, data=data, timeout=30) as response:
        return json.load(response)


def list_issues(repo):
    return _request("GET", f"/repos/{repo}/issues?state=open")


def add_label(repo, number, label):
    return _request("POST", f"/repos/{repo}/issues/{number}/labels", {"labels": [label]})


def comment(repo, number, text):
    return _request("POST", f"/repos/{repo}/issues/{number}/comments", {"body": text})
