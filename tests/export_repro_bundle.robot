*** Settings ***
Documentation     An exported reproducer bundle holds every file it needs and runs.
...               Both tests start their own Renode processes: a bundle is only
...               complete if it loads in a process that has compiled nothing else.
Library           OperatingSystem
Library           Process

*** Variables ***
${ROOT}           ${CURDIR}/..
# Use the interpreter with requirements.txt installed. Local runs default to
# python3 on PATH and can select a different interpreter with this variable.
${PYTHON}         %{REPRO_BUNDLE_PYTHON=python3}
# renode-test passes RENODETOOLS as <renode>/tools; the executables sit beside it.
${RENODE}         ${RENODETOOLS}/../renode
${RENODE_TEST}    ${RENODETOOLS}/../renode-test
${CHECKER}        ${ROOT}/scripts/check_repro_bundle.py
# A tracked profile with tracked firmware and a point that fails.
${PROFILE}        profiles/mcuboot_pr3011_move_broken.yaml

*** Keywords ***
Run Bundle Check
    [Arguments]    @{arguments}
    ${result}=    Run Process    ${PYTHON}    ${CHECKER}    @{arguments}
    ...    cwd=${ROOT}    stdout=${TEMPDIR}/repro_bundle_check.log    stderr=STDOUT    timeout=14 min    on_timeout=kill
    Log    ${result.stdout}
    Should Be Equal As Integers    ${result.rc}    0    msg=${result.stdout}    values=False
    RETURN    ${result.stdout}

*** Test Cases ***
Every Platform's Bundled Peripheral Sources Compile In A Fresh Renode
    [Documentation]    For each tracked platform description, the platform and
    ...                peripheral files the exporter bundles load in a new Renode.
    ${output}=    Run Bundle Check    compile    --renode    ${RENODE}    --jobs    2
    Should Contain    ${output}    platform loads passed

Exported Bundle Reproduces Its Recorded Outcome
    [Documentation]    Audits a tracked profile, exports a bundle for its first
    ...                failing point and runs the bundle's run.sh to the outcome
    ...                the audit recorded.
    ${output}=    Run Bundle Check    reproduce    --profile    ${PROFILE}
    ...    --renode    ${RENODE}    --renode-test    ${RENODE_TEST}    --audit-arg\=--workers    --audit-arg\=2
    Should Contain    ${output}    ok: the bundle reproduced the recorded outcome
