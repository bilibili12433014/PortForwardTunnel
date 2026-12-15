class TunnelError(Exception):
    pass


class AuthenticationError(TunnelError):
    pass


class ProtocolError(TunnelError):
    pass


class TaskError(TunnelError):
    pass
