from jobs import JobService, run_shell


def test_submit_hands_the_job_to_the_dispatcher():
    seen = []

    def dispatch(**kwargs):
        seen.append(kwargs)
        return run_shell(**kwargs)

    service = JobService(dispatcher=dispatch)
    assert service.submit("help") == 0
    assert seen == [{"job": "help"}]
