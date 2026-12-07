#!/usr/bin/env bash
# Download the tools of the CI jobs into BIN_DIR, at the versions and checksums of versions.env (linux amd64).
#   install-ci-tools.sh BIN_DIR           the static checks (fast job)
#   install-ci-tools.sh BIN_DIR cluster   the same, plus kind, helm and kubescape (cluster job)
# It talks to no cluster, so it has no context guard. Safe to run again: it overwrites what it installed.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools curl sha256sum tar python3

bin="${1:?usage: install-ci-tools.sh BIN_DIR [cluster]}"
set_name="${2:-static}"
case "${set_name}" in
  static | cluster) ;;
  *) echo "usage: install-ci-tools.sh BIN_DIR [cluster]" >&2; exit 2 ;;
esac
mkdir -p "${bin}"
bin="$(cd "${bin}" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

# fetch URL FILE SHA256: download into the temporary folder and stop unless the content is the expected one.
fetch() {
  curl -fsSL --retry 3 -o "${tmp}/$2" "$1"
  echo "$3  ${tmp}/$2" | sha256sum --check --strict --quiet
}

fetch "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" kubectl "${KUBECTL_SHA256}"
install -m 0755 "${tmp}/kubectl" "${bin}/kubectl"

fetch "https://github.com/koalaman/shellcheck/releases/download/${SHELLCHECK_VERSION}/shellcheck-${SHELLCHECK_VERSION}.linux.x86_64.tar.xz" \
  shellcheck.tar.xz "${SHELLCHECK_SHA256}"
tar -xJf "${tmp}/shellcheck.tar.xz" -C "${tmp}"
install -m 0755 "${tmp}/shellcheck-${SHELLCHECK_VERSION}/shellcheck" "${bin}/shellcheck"

fetch "https://github.com/yannh/kubeconform/releases/download/${KUBECONFORM_VERSION}/kubeconform-linux-amd64.tar.gz" \
  kubeconform.tar.gz "${KUBECONFORM_SHA256}"
tar -xzf "${tmp}/kubeconform.tar.gz" -C "${tmp}" kubeconform
install -m 0755 "${tmp}/kubeconform" "${bin}/kubeconform"

fetch "https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VERSION}/kyverno-cli_${KYVERNO_VERSION}_linux_x86_64.tar.gz" \
  kyverno.tar.gz "${KYVERNO_CLI_SHA256}"
tar -xzf "${tmp}/kyverno.tar.gz" -C "${tmp}" kyverno
install -m 0755 "${tmp}/kyverno" "${bin}/kyverno"

# yamllint is a Python package: its own virtual environment keeps it apart from the system's Python.
python3 -m venv "${bin}/yamllint-venv"
"${bin}/yamllint-venv/bin/pip" install --quiet --disable-pip-version-check \
  "yamllint==${YAMLLINT_VERSION}" "pathspec==${PATHSPEC_VERSION}" "PyYAML==${PYYAML_VERSION}"
ln -sf "${bin}/yamllint-venv/bin/yamllint" "${bin}/yamllint"

if [[ "${set_name}" == cluster ]]; then
  fetch "https://github.com/kubernetes-sigs/kind/releases/download/${KIND_VERSION}/kind-linux-amd64" kind "${KIND_SHA256}"
  install -m 0755 "${tmp}/kind" "${bin}/kind"

  fetch "https://get.helm.sh/helm-${HELM_VERSION}-linux-amd64.tar.gz" helm.tar.gz "${HELM_SHA256}"
  tar -xzf "${tmp}/helm.tar.gz" -C "${tmp}" linux-amd64/helm
  install -m 0755 "${tmp}/linux-amd64/helm" "${bin}/helm"

  kubescape_asset="kubescape_${KUBESCAPE_VERSION#v}_linux_amd64"
  fetch "https://github.com/kubescape/kubescape/releases/download/${KUBESCAPE_VERSION}/${kubescape_asset}" \
    kubescape "${KUBESCAPE_SHA256}"
  install -m 0755 "${tmp}/kubescape" "${bin}/kubescape"

  "${bin}/kind" version
  echo "helm $("${bin}/helm" version --short)"
  "${bin}/kubescape" version | grep 'current version'
fi

# Print what was installed, so the CI log shows which versions actually ran.
"${bin}/kubectl" version --client
"${bin}/shellcheck" --version | grep '^version:'
"${bin}/yamllint" --version
echo "kubeconform $("${bin}/kubeconform" -v)"
"${bin}/kyverno" version | grep '^Version:'
