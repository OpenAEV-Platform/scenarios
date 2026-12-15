"""The mappers of a workflow, read with their step and the scope: a mapper fills an argument or a
field its step has, a host stays within an allowlist rule of its kind, and the payload never runs
a mapped argument as code."""

import json
from typing import Any

import pytest

from scenario_tools.domain.policy.mapper_rules import mapper_refusals
from scenario_tools.domain.shared.workflow import (
    CONDITION_MAPPER_KEY,
    CONDITION_MAPPER_RUN,
    CONDITION_MAPPER_SCOPE,
    Refusal,
)

AT = "/scenario_workflow/workflow_steps"
PAYLOAD = "step_data/inject_injector_contract/injector_contract_payload"


def _decode(text: str, field: str) -> Any:
    """JSON text decoded, for the two fields the rules decode; ``None`` when it is not JSON."""
    assert field in ("step_data", "injector_contract_content")
    try:
        return json.loads(text)
    except ValueError:
        return None


def _mapper(key: str = "domain", *types: str) -> dict[str, Any]:
    return {
        "condition_id": f"m-{key}",
        "condition_parent_id": None,
        "condition_is_root": True,
        "condition_type": "MAPPER",
        "condition_mapping_type": "GLOBAL",
        "condition_key": key,
        "condition_key_types": list(types or ("domain",)),
        "condition_value": None,
    }


def _payload_step(command: str, *conditions: dict[str, Any], **payload: Any) -> dict[str, Any]:
    """A step that runs a command payload whose argument ``domain`` its command names."""
    contract = {
        "injector_contract_content": json.dumps({"fields": [{"key": "obfuscator"}]}),
        "injector_contract_payload": {
            "payload_type": "Command",
            "command_executor": "bash",
            "command_content": command,
            "payload_arguments": [{"key": "domain", "type": "text", "default_value": ""}],
            **payload,
        },
    }
    return {
        "step_id": "s1",
        "step_data": {"inject_injector_contract": contract},
        "step_conditions": list(conditions),
    }


def _contract_step(*conditions: dict[str, Any], text: bool = False) -> dict[str, Any]:
    """A step that runs a contract with no payload, whose fields are ``domain`` and ``address``."""
    fields = {"fields": [{"key": "domain"}, {"key": "address"}]}
    data: Any = {
        "inject_injector_contract": {"injector_contract_content": json.dumps(fields)},
    }
    return {
        "step_id": "s1",
        "step_data": json.dumps(data) if text else data,
        "step_conditions": list(conditions),
    }


def _rule(kind: str, mode: str = "ALLOWLIST") -> dict[str, Any]:
    return {
        "workflow_scope_rule_selected_mode": mode,
        "workflow_scope_rule_value_type": kind,
        "workflow_scope_rule_value": "example.com",
    }


def _refusals(*steps: dict[str, Any], rules: tuple[dict[str, Any], ...] = ()) -> list[Refusal]:
    workflow = {"workflow_steps": list(steps), "workflow_scope_rules": list(rules)}
    return list(mapper_refusals({"scenario_workflow": workflow}, _decode))


DOMAIN_ALLOWED = (_rule("DOMAIN"),)


@pytest.mark.parametrize("text", [False, True])
def test_a_mapper_that_fills_a_field_of_its_contract_passes(text: bool) -> None:
    step = _contract_step(_mapper(), _mapper("address", "ipv4"), text=text)
    assert _refusals(step, rules=(_rule("DOMAIN"), _rule("IP"))) == []


def test_a_mapper_that_fills_an_argument_of_its_payload_passes() -> None:
    step = _payload_step("nslookup #{domain}", _mapper())
    assert _refusals(step, rules=DOMAIN_ALLOWED) == []


@pytest.mark.parametrize("key", ["targets_x", "Domain", None])
def test_a_mapper_whose_key_names_nothing_of_its_step_is_refused(key: object) -> None:
    mapper = {**_mapper(), "condition_key": key}
    assert _refusals(_contract_step(mapper), rules=DOMAIN_ALLOWED) == [
        Refusal(CONDITION_MAPPER_KEY, f"{AT}/0/step_conditions/0/condition_key")
    ]


def test_a_step_whose_inject_cannot_be_read_has_nothing_to_fill() -> None:
    step = {**_contract_step(_mapper()), "step_data": "not json"}
    assert _refusals(step, rules=DOMAIN_ALLOWED) == [
        Refusal(CONDITION_MAPPER_KEY, f"{AT}/0/step_conditions/0/condition_key")
    ]


@pytest.mark.parametrize(
    ("kind", "rules"),
    [
        ("domain", ()),
        ("domain", (_rule("DOMAIN", "DENYLIST"),)),
        ("domain", (_rule("IP"),)),
        ("ipv4", (_rule("DOMAIN"),)),
        ("ipv6", ()),
        ("ip_subnet", (_rule("IP"),)),
    ],
)
def test_a_host_with_no_allowlist_rule_of_its_kind_is_refused(
    kind: str, rules: tuple[dict[str, Any], ...]
) -> None:
    assert _refusals(_contract_step(_mapper("domain", kind)), rules=rules) == [
        Refusal(CONDITION_MAPPER_SCOPE, f"{AT}/0/step_conditions/0/condition_key_types")
    ]


@pytest.mark.parametrize(
    ("kind", "rule"),
    [
        ("domain", "DOMAIN"),
        ("ipv4", "IP"),
        ("ipv4", "IP_SUBNET"),
        ("ipv6", "IP"),
        ("ip_subnet", "IP_SUBNET"),
    ],
)
def test_a_host_within_an_allowlist_rule_of_its_kind_passes(kind: str, rule: str) -> None:
    assert _refusals(_contract_step(_mapper("domain", kind)), rules=(_rule(rule),)) == []


def test_a_mapper_with_several_host_types_needs_a_rule_for_each() -> None:
    mapper = _mapper("domain", "domain", "ipv4")
    assert _refusals(_contract_step(mapper), rules=DOMAIN_ALLOWED) == [
        Refusal(CONDITION_MAPPER_SCOPE, f"{AT}/0/step_conditions/0/condition_key_types")
    ]
    assert _refusals(_contract_step(mapper), rules=(_rule("DOMAIN"), _rule("IP"))) == []


@pytest.mark.parametrize(
    "command",
    [
        "eval #{domain}",
        'eval "dig #{domain}"',
        'bash -c "dig #{domain}"',
        "sh -c 'dig '#{domain}",
        "/bin/sh -ec #{domain}",
        "zsh -l -c #{domain}",
        "cmd.exe /c nslookup #{domain}",
        "cmd /Q /C nslookup #{domain}",
        "powershell.exe -NoProfile -Command Resolve-DnsName #{domain}",
        "pwsh -c #{domain}",
        "iex #{domain}",
        'Invoke-Expression "Resolve-DnsName #{domain}"',
        "[ScriptBlock]::Create(#{domain})",
        "python3 -c #{domain}",
        "perl -e #{domain}",
        "source #{domain}",
        ". #{domain}",
        "#{domain}",
        "  #{domain} --version",
        '"#{domain}"',
        "echo ok; #{domain}",
        "true && #{domain}",
        "echo ok | #{domain}",
        "echo $(#{domain})",
        "echo `#{domain}`",
        "{ #{domain}; }",
        "dig example.com\neval #{domain}",
        "exec #{domain}",
        "env #{domain}",
        "env LANG=C nslookup #{domain}",
        "sudo nslookup #{domain}",
        "echo ok | xargs -n1 #{domain}",
        "xargs nslookup #{domain}",
        "find . -exec #{domain} \\;",
        "find . -name x -execdir #{domain} {} +",
        "echo #{domain} | bash",
        "echo #{domain} | /bin/sh -s",
        'bash <<< "#{domain}"',
        '"bash" -c "#{domain}"',
        "bash '-c' \"#{domain}\"",
        "Start-Process #{domain}",
        'Start-Process -FilePath "nslookup" -ArgumentList #{domain}',
        "command #{domain}",
        "nohup nslookup #{domain} &",
        "timeout 5 nslookup #{domain}",
        "if #{domain}; then echo ok; fi",
        'while true; do "#{domain}"; done',
        '& "#{domain}"',
        "A=1 #{domain}",
        'x="#{domain}"\neval "$x"',
        "bash -c 'echo ok'\nnslookup #{domain}",
        "eval #{other}\nnslookup #{domain}",
        "nslookup #{domain} \\\n  | sh",
        "'eval' #{domain}",
        "e\\val #{domain}",
        "ev\\\nal x\nnslookup #{domain}",
        "cat <(eval x) #{domain}",
        "cmd.exe /c echo #{domain}",
        "C:\\Windows\\System32\\cmd.exe /c echo #{domain}",
        "sudo bash -c 'echo ok'\nnslookup #{domain}",
        "/bin/s\\h -c 'echo ok'\nnslookup #{domain}",
        "# resolve the host\neval x\nnslookup #{domain}",
    ],
)
def test_a_payload_that_runs_a_mapped_argument_as_code_is_refused(command: str) -> None:
    step = _payload_step(command, _mapper())
    assert _refusals(step, rules=DOMAIN_ALLOWED) == [
        Refusal(CONDITION_MAPPER_RUN, f"{AT}/0/{PAYLOAD}/command_content")
    ]


@pytest.mark.parametrize(
    "command",
    [
        "nslookup #{domain}",
        "dig +short #{domain} | sort",
        "curl -s https://#{domain}/ -o /dev/null",
        "echo $(dig +short #{domain})",
        "ssh -c aes128-ctr user@#{domain}",
        "curl https://#{domain}/source",
        "nslookup \\\n  #{domain}",
        "echo ok > #{domain}.log",
        "echo '#x' \"a;b\" #{domain}",
        "nslookup #{domain} 2>&1",
        "nslookup #{domain} # a comment; eval would run it",
        "curl -d source=1 https://#{domain}/eval/exec",
        "echo it's #{domain}",
        "#!/bin/bash\n# eval or sh -c would run it\nnslookup #{domain}",
        "nslookup #{domain} # never piped to sh",
        "for host in #{domain}; do nslookup $host; done",
        "C:\\Windows\\System32\\nslookup.exe #{domain}",
        "openssl s_client -connect #{domain}:443 </dev/null",
        "Resolve-DnsName -Name #{domain}",
    ],
)
def test_a_payload_that_gives_a_mapped_argument_to_a_command_passes(command: str) -> None:
    step = _payload_step(command, _mapper())
    assert _refusals(step, rules=DOMAIN_ALLOWED) == []


def test_every_command_of_the_payload_is_read() -> None:
    step = _payload_step(
        "nslookup #{domain}",
        _mapper(),
        payload_cleanup_command="eval #{domain}",
        payload_prerequisites=[
            {"executor": "bash", "get_command": "true", "check_command": "sh -c #{domain}"},
            "not an object",
        ],
    )
    assert _refusals(step, rules=DOMAIN_ALLOWED) == [
        Refusal(CONDITION_MAPPER_RUN, f"{AT}/0/{PAYLOAD}/payload_cleanup_command"),
        Refusal(CONDITION_MAPPER_RUN, f"{AT}/0/{PAYLOAD}/payload_prerequisites/0/check_command"),
    ]


def test_a_payload_that_runs_an_argument_no_mapper_fills_is_not_this_rule_s() -> None:
    step = _payload_step("eval #{domain}", {**_mapper(), "condition_type": "DEPEND_ON"})
    assert _refusals(step) == []


def test_each_step_is_read_with_its_own_mappers() -> None:
    first = _payload_step("eval #{domain}")
    second = {**_contract_step(_mapper()), "step_id": "s2"}
    assert _refusals(first, second) == [
        Refusal(CONDITION_MAPPER_SCOPE, f"{AT}/1/step_conditions/0/condition_key_types")
    ]


def test_a_workflow_of_another_shape_holds_no_mapper() -> None:
    assert list(mapper_refusals({"scenario_workflow": {"workflow_steps": "x"}}, _decode)) == []
    assert list(mapper_refusals(None, _decode)) == []


def test_a_step_with_no_list_of_conditions_holds_no_mapper() -> None:
    step = {key: value for key, value in _contract_step().items() if key != "step_conditions"}
    assert _refusals(step) == []


def test_types_of_another_shape_are_left_to_the_shape_rules() -> None:
    mapper = {**_mapper(), "condition_key_types": None}
    assert _refusals(_contract_step(mapper)) == []


def test_fields_and_arguments_of_another_shape_name_nothing() -> None:
    fields = {"fields": ["not an object", {"key": 5}, {"key": "domain"}]}
    contract = {
        "injector_contract_content": json.dumps(fields),
        "injector_contract_payload": {"payload_arguments": ["x", {"key": None}]},
    }
    step = {
        "step_id": "s1",
        "step_data": {"inject_injector_contract": contract},
        "step_conditions": [_mapper(), _mapper("address", "ipv4")],
    }
    assert _refusals(step, rules=(_rule("DOMAIN"), _rule("IP"))) == [
        Refusal(CONDITION_MAPPER_KEY, f"{AT}/0/step_conditions/1/condition_key")
    ]


def test_a_rule_or_a_key_of_another_shape_is_read_as_none() -> None:
    rules = ({**_rule("DOMAIN"), "workflow_scope_rule_value_type": ["DOMAIN"]},)
    assert _refusals(_contract_step(_mapper()), rules=rules) == [
        Refusal(CONDITION_MAPPER_SCOPE, f"{AT}/0/step_conditions/0/condition_key_types")
    ]
    mapper = {**_mapper(), "condition_key": ["domain"]}
    assert _refusals(_contract_step(mapper), rules=DOMAIN_ALLOWED) == [
        Refusal(CONDITION_MAPPER_KEY, f"{AT}/0/step_conditions/0/condition_key")
    ]


def test_a_part_of_another_shape_is_read_as_nothing() -> None:
    step = {**_contract_step(), "step_conditions": None}
    assert _refusals(step, rules=DOMAIN_ALLOWED) == []
    mapper = {**_mapper(), "condition_key_types": None}
    assert _refusals(_contract_step(mapper)) == []
