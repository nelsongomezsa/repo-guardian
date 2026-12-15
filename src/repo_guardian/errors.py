class GuardianError(Exception):
    """Error esperado: se muestra al usuario sin stack trace."""


class ToolMissingError(GuardianError):
    """Un escáner no está instalado."""
