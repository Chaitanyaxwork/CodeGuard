"""Exception hierarchy. Every error surfaced to users derives from CodeGuardError."""


class CodeGuardError(Exception):
    """Base class for all CodeGuard errors."""


class ConfigError(CodeGuardError):
    """Invalid or unsafe configuration."""


class NonLocalEndpointError(ConfigError):
    """The configured inference endpoint is not a loopback address."""


class ValidationError(CodeGuardError):
    """Data failed schema validation."""


class FileReadError(CodeGuardError):
    """A source file could not be read safely."""


class GitError(CodeGuardError):
    """A git operation failed or was rejected."""


class PatchError(CodeGuardError):
    """A suggested patch is invalid, unsafe, or could not be applied."""


class LLMError(CodeGuardError):
    """Base class for local-model failures."""


class ProviderUnavailableError(LLMError):
    """The local inference service cannot be reached."""


class ModelNotFoundError(LLMError):
    """The requested model is not installed in the local runtime."""


class InferenceTimeoutError(LLMError):
    """The local model did not answer within the configured timeout."""


class InvalidModelResponseError(LLMError):
    """The model answered, but not with a valid structured response."""
