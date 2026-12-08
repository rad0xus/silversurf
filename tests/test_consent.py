from core.consent import ConsentManager, ConsentRequest, ConsentStatus


def request(output_path="/tmp/output"):
    return ConsentRequest(
        action="Nmap scan",
        target="127.0.0.1",
        rationale="Test",
        impact="Network traffic",
        command="nmap -sT 127.0.0.1",
        output_path=output_path,
    )


def test_missing_output_path_is_invalid():
    manager = ConsentManager(input_fn=lambda prompt: "yes")
    decision = manager.request(request(output_path=""))
    assert decision.status == ConsentStatus.INVALID


def test_approval_and_denial_are_operation_specific():
    approved = ConsentManager(input_fn=lambda prompt: "yes").request(request())
    denied = ConsentManager(input_fn=lambda prompt: "no").request(request())
    assert approved.approved
    assert not denied.approved


def test_eof_fails_closed():
    def eof(prompt):
        raise EOFError

    decision = ConsentManager(input_fn=eof).request(request())
    assert decision.status == ConsentStatus.DENIED
