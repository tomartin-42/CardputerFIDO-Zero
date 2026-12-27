class ExitApplication(Exception):
    """Request application shutdown."""
    pass


class VaultLocked(Exception):
    pass
