#!/usr/bin/env bash
# apt_install.sh <package>...: installs packages of Ubuntu on a machine of the workflows.
# If the first mirror does not deliver in time, the second one is asked.
set -euo pipefail

case "$(dpkg --print-architecture)" in
    amd64) mirrors=(http://azure.archive.ubuntu.com/ubuntu http://archive.ubuntu.com/ubuntu) ;;
    *) mirrors=(http://azure.ports.ubuntu.com/ubuntu-ports http://ports.ubuntu.com/ubuntu-ports) ;;
esac
series="$(. /etc/os-release && echo "$VERSION_CODENAME")"
list=/etc/apt/apt-install.list # not in sources.list.d: only the calls below read it
options=(-o "Dir::Etc::SourceList=$list" -o Dir::Etc::SourceParts=/dev/null -o APT::Update::Error-Mode=any
         -o Acquire::Retries=3 -o Acquire::http::Timeout=30)

for mirror in "${mirrors[@]}"; do
    for suite in "$series" "$series-updates" "$series-security"; do
        echo "deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] $mirror $suite main restricted universe multiverse"
    done | sudo tee "$list" > /dev/null
    if sudo timeout 100 apt-get "${options[@]}" update &&
       sudo timeout 180 apt-get "${options[@]}" install -y --no-upgrade --download-only "$@"; then
        sudo timeout 600 apt-get "${options[@]}" install -y --no-upgrade "$@"
        echo "APT_INSTALL_OK mirror=$mirror"
        exit 0
    fi
    echo "::warning::$mirror did not deliver in time: $*"
done
exit 1
