# Vulnerable demo

These files are deliberately unsafe. They use synthetic values that look like real identifiers so you can see Souq Guard in action.

Do not copy these files into a production repository.

To try the gate locally:

```bash
# from the Souq Guard repository
go build -o souqguard ./cmd/souqguard

mkdir /tmp/souqguard-demo && cd /tmp/souqguard-demo
git init -b main && git commit --allow-empty -m "base"
cp -R /path/to/souq-guard/examples/vulnerable-demo/. .

/path/to/souq-guard/souqguard scan --repo . --mode warn
```

With no `--base`, Souq Guard scans uncommitted and untracked files against `HEAD`. You should see findings for the BVN and account number in `src/customer.ts`; the missing consent control and privacy notice on the form in `src/collect-form.tsx`; the public bucket and database in `infra/main.tf`; the privileged Kubernetes pod; and the workflow risks in `.github/workflows/deploy.yml`, including `pull_request_target`, `write-all`, unpinned Actions, expression injection and a cloud authentication job with no environment approval.

To see the blocking gate, add `--mode block`; the command exits `1`. To see inline suggestions for the Terraform and Kubernetes fixes, add `--mode fix`.
