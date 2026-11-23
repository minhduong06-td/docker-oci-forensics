class AnalyzerError(Exception):
    """Base error shown to CLI users."""


class InputError(AnalyzerError):
    pass


class IntegrityError(AnalyzerError):
    pass


class UnsupportedError(AnalyzerError):
    pass


class SelectionError(AnalyzerError):
    pass


class RecoveryError(AnalyzerError):
    pass


class ReportingError(AnalyzerError):
    pass
