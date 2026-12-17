from passmgr.cli.commands import account, manage, person


def register_all(registry) -> None:
    for module in (person, account, manage):
        module.register(registry)
