"""Test-only FastAPI Fake GitHub Server with strict RS256 App JWT verification and fault injection (D1).

Never contacts github.com. Private keys for tests are generated strictly at
runtime via ``generate_test_rsa_keypair()`` and never committed to source.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
import jwt


def generate_test_rsa_keypair() -> tuple[str, str]:
    """Generate a fresh 2048-bit RSA (private_pem, public_pem) pair in memory at runtime."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return private_pem, public_pem


def _sha1_hex(data: bytes) -> str:
    return hashlib.sha1(data, usedforsecurity=False).hexdigest()


@dataclass
class FaultRule:
    """Queued fault for a given (method, path_substring) pair."""

    method: str
    path_contains: str
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    body: dict[str, Any] = field(default_factory=lambda: {"message": "injected fault"})
    remaining: int = 1
    apply_after_mutation: bool = False


@dataclass
class FakeRepoState:
    github_repo_id: int
    installation_id: int
    owner: str
    name: str
    default_branch: str = "main"
    is_private: bool = True
    archived: bool = False
    blobs: dict[str, bytes] = field(default_factory=dict)
    trees: dict[str, dict[str, str]] = field(default_factory=dict)  # tree_sha -> {path: blob_sha}
    commits: dict[str, dict[str, Any]] = field(default_factory=dict)  # commit_sha -> commit dict
    refs: dict[str, str] = field(default_factory=dict)  # "heads/main" -> commit_sha
    symlinks: dict[str, str] = field(default_factory=dict)  # path -> target
    pulls: list[dict[str, Any]] = field(default_factory=list)
    reviews: dict[int, list[dict[str, Any]]] = field(default_factory=dict)  # pr_number -> reviews
    check_runs: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # commit_sha -> check runs

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    def seed_commit(
        self,
        *,
        files: dict[str, bytes],
        branch: str | None = None,
        commit_sha: str | None = None,
        parent_sha: str | None = None,
        message: str = "seed commit",
    ) -> str:
        tree_map: dict[str, str] = {}
        for path, raw in sorted(files.items()):
            bsha = _sha1_hex(b"blob:" + raw)
            self.blobs[bsha] = raw
            tree_map[path] = bsha
        tsha = _sha1_hex(b"tree:" + repr(sorted(tree_map.items())).encode("utf-8"))
        self.trees[tsha] = tree_map
        csha = commit_sha or _sha1_hex(f"commit:{tsha}:{parent_sha}:{message}".encode("utf-8"))
        self.commits[csha] = {
            "sha": csha,
            "tree": {"sha": tsha},
            "parents": [{"sha": parent_sha}] if parent_sha else [],
            "message": message,
            "author": {"name": "seed", "email": "seed@example.com"},
            "committer": {"name": "seed", "email": "seed@example.com"},
        }
        if branch:
            self.refs[f"heads/{branch}"] = csha
        return csha

    def get_files_at_commit(self, commit_sha: str) -> dict[str, bytes]:
        commit = self.commits[commit_sha]
        tree = self.trees[commit["tree"]["sha"]]
        return {p: self.blobs[bsha] for p, bsha in tree.items()}


class FakeGitHubState:
    """In-memory state & fault injector for the test-only Fake GitHub Server."""

    def __init__(self, *, app_id: int, public_key_pem: str) -> None:
        self.app_id = int(app_id)
        self.public_key_pem = public_key_pem
        self.installations: dict[int, dict[str, Any]] = {}
        self.revoked_installations: set[int] = set()
        self.repos: dict[tuple[str, str], FakeRepoState] = {}
        self.issued_tokens: dict[str, tuple[int, datetime]] = {}  # token -> (installation_id, expires_at)
        self.faults: list[FaultRule] = []
        self.request_log: list[tuple[str, str, int]] = []
        self.token_exchange_count: int = 0
        self.token_ttl_seconds: int = 3600

    def add_installation(self, installation_id: int, account_login: str = "aegis-org") -> None:
        self.installations[int(installation_id)] = {
            "id": int(installation_id),
            "account": {"login": account_login, "type": "Organization"},
            "app_id": self.app_id,
        }

    def revoke_installation(self, installation_id: int) -> None:
        self.revoked_installations.add(int(installation_id))

    def add_repo(
        self,
        *,
        github_repo_id: int,
        installation_id: int,
        owner: str,
        name: str,
        default_branch: str = "main",
        files: dict[str, bytes] | None = None,
        base_commit_sha: str | None = None,
    ) -> FakeRepoState:
        if installation_id not in self.installations:
            self.add_installation(installation_id, account_login=owner)
        repo = FakeRepoState(
            github_repo_id=github_repo_id,
            installation_id=installation_id,
            owner=owner,
            name=name,
            default_branch=default_branch,
        )
        if files is not None:
            repo.seed_commit(files=files, branch=default_branch, commit_sha=base_commit_sha)
        self.repos[(owner, name)] = repo
        return repo

    def add_fault(self, rule: FaultRule) -> None:
        self.faults.append(rule)

    def _consume_fault(self, method: str, path: str, *, after_mutation: bool = False) -> FaultRule | None:
        for rule in self.faults:
            if (
                rule.remaining > 0
                and rule.apply_after_mutation is after_mutation
                and rule.method.upper() == method.upper()
                and rule.path_contains in path
            ):
                rule.remaining -= 1
                return rule
        return None


def create_fake_github_app(state: FakeGitHubState) -> FastAPI:
    """Create a FastAPI app emulating the minimal GitHub App & Git Database API surface."""
    app = FastAPI(title="AEGIS Fake GitHub Server (Test-Only)")

    def _verify_app_jwt(auth_header: str | None) -> dict[str, Any]:
        if not auth_header or not auth_header.startswith("Bearer "):
            raise HTTPException(status_code=401, detail={"message": "Missing App JWT"})
        token = auth_header.removeprefix("Bearer ").strip()
        try:
            header = jwt.get_unverified_header(token)
        except Exception as exc:
            raise HTTPException(status_code=401, detail={"message": "Malformed JWT header"}) from exc
        if header.get("alg") != "RS256":
            raise HTTPException(status_code=401, detail={"message": "Algorithm must be RS256"})
        try:
            decoded = jwt.decode(
                token,
                state.public_key_pem,
                algorithms=["RS256"],
                options={"require": ["exp", "iat", "iss"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise HTTPException(status_code=401, detail={"message": "App JWT expired"}) from exc
        except jwt.InvalidTokenError as exc:
            raise HTTPException(status_code=401, detail={"message": "Invalid App JWT signature"}) from exc
        if str(decoded.get("iss")) != str(state.app_id):
            raise HTTPException(status_code=401, detail={"message": "App JWT iss mismatch"})
        return decoded

    def _verify_installation_token(auth_header: str | None) -> int:
        if not auth_header or not auth_header.startswith("Bearer "):
            raise HTTPException(status_code=401, detail={"message": "Missing installation token"})
        token = auth_header.removeprefix("Bearer ").strip()
        info = state.issued_tokens.get(token)
        if info is None:
            raise HTTPException(status_code=401, detail={"message": "Bad credentials"})
        inst_id, exp = info
        if inst_id in state.revoked_installations:
            raise HTTPException(status_code=403, detail={"message": "Installation revoked"})
        if exp <= datetime.now(timezone.utc):
            raise HTTPException(status_code=401, detail={"message": "Installation token expired"})
        return inst_id

    def _get_repo(owner: str, repo_name: str, inst_id: int) -> FakeRepoState:
        repo = state.repos.get((owner, repo_name))
        if repo is None or repo.installation_id != inst_id:
            raise HTTPException(status_code=404, detail={"message": "Not Found"})
        return repo

    @app.middleware("http")
    async def fault_and_log_middleware(request: Request, call_next):
        fault = state._consume_fault(request.method, request.url.path, after_mutation=False)
        if fault is not None:
            state.request_log.append((request.method, request.url.path, fault.status_code))
            return JSONResponse(status_code=fault.status_code, content=fault.body, headers=fault.headers)
        response = await call_next(request)
        post_fault = state._consume_fault(request.method, request.url.path, after_mutation=True)
        if post_fault is not None:
            state.request_log.append((request.method, request.url.path, post_fault.status_code))
            return JSONResponse(
                status_code=post_fault.status_code,
                content=post_fault.body,
                headers=post_fault.headers,
            )
        state.request_log.append((request.method, request.url.path, response.status_code))
        return response

    @app.get("/app/installations")
    def list_installations(authorization: str | None = Header(default=None)):
        _verify_app_jwt(authorization)
        return [
            inst
            for iid, inst in state.installations.items()
            if iid not in state.revoked_installations
        ]

    @app.post("/app/installations/{installation_id}/access_tokens", status_code=201)
    def create_installation_token(
        installation_id: int,
        authorization: str | None = Header(default=None),
    ):
        _verify_app_jwt(authorization)
        if installation_id not in state.installations or installation_id in state.revoked_installations:
            raise HTTPException(status_code=404, detail={"message": "Installation not found or revoked"})
        state.token_exchange_count += 1
        token = f"ghs_fake_{secrets.token_hex(16)}"
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=state.token_ttl_seconds)
        state.issued_tokens[token] = (installation_id, expires_at)
        return {
            "token": token,
            "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
            "permissions": {
                "metadata": "read",
                "contents": "write",
                "pull_requests": "write",
                "checks": "read",
            },
        }

    @app.get("/installation/repositories")
    def list_installation_repositories(authorization: str | None = Header(default=None)):
        inst_id = _verify_installation_token(authorization)
        repos = [
            {
                "id": r.github_repo_id,
                "name": r.name,
                "full_name": r.full_name,
                "owner": {"login": r.owner},
                "default_branch": r.default_branch,
                "private": r.is_private,
                "archived": r.archived,
            }
            for r in state.repos.values()
            if r.installation_id == inst_id
        ]
        return {"total_count": len(repos), "repositories": repos}

    @app.get("/repos/{owner}/{repo_name}")
    def get_repository(owner: str, repo_name: str, authorization: str | None = Header(default=None)):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        return {
            "id": r.github_repo_id,
            "name": r.name,
            "full_name": r.full_name,
            "owner": {"login": r.owner},
            "default_branch": r.default_branch,
            "private": r.is_private,
            "archived": r.archived,
        }

    @app.get("/repos/{owner}/{repo_name}/git/ref/{ref_path:path}")
    def get_ref(owner: str, repo_name: str, ref_path: str, authorization: str | None = Header(default=None)):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        sha = r.refs.get(ref_path)
        if sha is None:
            raise HTTPException(status_code=404, detail={"message": "Not Found"})
        return {"ref": f"refs/{ref_path}", "object": {"sha": sha, "type": "commit"}}

    @app.post("/repos/{owner}/{repo_name}/git/refs", status_code=201)
    def create_ref(
        owner: str,
        repo_name: str,
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
    ):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        full_ref = str(body.get("ref") or "")
        sha = str(body.get("sha") or "")
        if not full_ref.startswith("refs/heads/") or sha not in r.commits:
            raise HTTPException(status_code=422, detail={"message": "Invalid ref or commit SHA"})
        short = full_ref.removeprefix("refs/")
        if short in r.refs:
            raise HTTPException(status_code=422, detail={"message": "Reference already exists"})
        r.refs[short] = sha
        return {"ref": full_ref, "object": {"sha": sha, "type": "commit"}}

    @app.get("/repos/{owner}/{repo_name}/git/commits/{sha}")
    def get_commit(owner: str, repo_name: str, sha: str, authorization: str | None = Header(default=None)):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        c = r.commits.get(sha)
        if c is None:
            raise HTTPException(status_code=404, detail={"message": "Commit not found"})
        return c

    @app.get("/repos/{owner}/{repo_name}/contents/{file_path:path}")
    def get_file_content(
        owner: str,
        repo_name: str,
        file_path: str,
        ref: str = Query(default="main"),
        authorization: str | None = Header(default=None),
    ):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        commit_sha = ref if ref in r.commits else r.refs.get(f"heads/{ref}")
        if commit_sha is None or commit_sha not in r.commits:
            raise HTTPException(status_code=404, detail={"message": "Ref not found"})
        if file_path in r.symlinks:
            return {
                "type": "symlink",
                "path": file_path,
                "sha": _sha1_hex(r.symlinks[file_path].encode("utf-8")),
                "target": r.symlinks[file_path],
            }
        tree_sha = r.commits[commit_sha]["tree"]["sha"]
        blob_sha = r.trees.get(tree_sha, {}).get(file_path)
        if blob_sha is None:
            raise HTTPException(status_code=404, detail={"message": "File not found"})
        raw = r.blobs[blob_sha]
        return {
            "type": "file",
            "path": file_path,
            "sha": blob_sha,
            "encoding": "base64",
            "content": base64.b64encode(raw).decode("ascii"),
        }

    @app.post("/repos/{owner}/{repo_name}/git/blobs", status_code=201)
    def create_blob(
        owner: str,
        repo_name: str,
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
    ):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        encoding = body.get("encoding", "utf-8")
        content = str(body.get("content") or "")
        raw = base64.b64decode(content) if encoding == "base64" else content.encode("utf-8")
        bsha = _sha1_hex(b"blob:" + raw)
        r.blobs[bsha] = raw
        return {"sha": bsha}

    @app.post("/repos/{owner}/{repo_name}/git/trees", status_code=201)
    def create_tree(
        owner: str,
        repo_name: str,
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
    ):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        base_tree_sha = body.get("base_tree")
        merged = dict(r.trees.get(base_tree_sha, {})) if base_tree_sha else {}
        for entry in body.get("tree") or []:
            merged[str(entry["path"])] = str(entry["sha"])
        tsha = _sha1_hex(b"tree:" + repr(sorted(merged.items())).encode("utf-8"))
        r.trees[tsha] = merged
        return {"sha": tsha}

    @app.post("/repos/{owner}/{repo_name}/git/commits", status_code=201)
    def create_commit(
        owner: str,
        repo_name: str,
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
    ):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        tree_sha = str(body.get("tree") or "")
        parents = [str(p) for p in (body.get("parents") or [])]
        message = str(body.get("message") or "")
        if tree_sha not in r.trees:
            raise HTTPException(status_code=422, detail={"message": "Unknown tree SHA"})
        csha = _sha1_hex(f"commit:{tree_sha}:{parents}:{message}".encode("utf-8"))
        r.commits[csha] = {
            "sha": csha,
            "tree": {"sha": tree_sha},
            "parents": [{"sha": p} for p in parents],
            "message": message,
            "author": body.get("author") or {},
            "committer": body.get("committer") or {},
        }
        return r.commits[csha]

    @app.post("/repos/{owner}/{repo_name}/pulls", status_code=201)
    def create_pull(
        owner: str,
        repo_name: str,
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
    ):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        head = str(body.get("head") or "")
        base = str(body.get("base") or "")
        if f"heads/{head}" not in r.refs:
            raise HTTPException(status_code=422, detail={"message": "Head branch does not exist"})
        for existing in r.pulls:
            if existing["head"]["ref"] == head and existing["state"] == "open":
                raise HTTPException(status_code=422, detail={"message": "A pull request already exists"})
        num = len(r.pulls) + 1
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        pr = {
            "id": (r.github_repo_id * 10_000) + num,
            "number": num,
            "state": "open",
            "draft": bool(body.get("draft", False)),
            "merged": False,
            "title": str(body.get("title") or ""),
            "body": str(body.get("body") or ""),
            "html_url": f"https://github.example.test/{r.full_name}/pull/{num}",
            "head": {"ref": head, "sha": r.refs[f"heads/{head}"]},
            "base": {"ref": base, "sha": r.refs.get(f"heads/{base}", "")},
            "created_at": now,
            "updated_at": now,
        }
        r.pulls.append(pr)
        return pr

    @app.get("/repos/{owner}/{repo_name}/pulls")
    def list_pulls(
        owner: str,
        repo_name: str,
        head: str | None = Query(default=None),
        state_filter: str = Query(default="all", alias="state"),
        authorization: str | None = Header(default=None),
    ):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        out = []
        for pr in r.pulls:
            if state_filter != "all" and pr["state"] != state_filter:
                continue
            if head:
                branch = head.split(":", 1)[-1]
                if pr["head"]["ref"] != branch:
                    continue
            out.append(pr)
        return out

    @app.get("/repos/{owner}/{repo_name}/pulls/{pr_number}")
    def get_pull(owner: str, repo_name: str, pr_number: int, authorization: str | None = Header(default=None)):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        for pr in r.pulls:
            if pr["number"] == pr_number:
                return pr
        raise HTTPException(status_code=404, detail={"message": "Pull request not found"})

    @app.get("/repos/{owner}/{repo_name}/pulls/{pr_number}/reviews")
    def list_pull_reviews(owner: str, repo_name: str, pr_number: int, authorization: str | None = Header(default=None)):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        return list(r.reviews.get(pr_number, []))

    @app.get("/repos/{owner}/{repo_name}/commits/{ref}/check-runs")
    def list_check_runs(owner: str, repo_name: str, ref: str, authorization: str | None = Header(default=None)):
        inst_id = _verify_installation_token(authorization)
        r = _get_repo(owner, repo_name, inst_id)
        runs = list(r.check_runs.get(ref, []))
        return {"total_count": len(runs), "check_runs": runs}

    return app
