"""Provider credential validation for brianhu/dmn_core 1.0.0."""

from dify_plugin import ToolProvider
from dify_plugin.errors.tool import ToolProviderCredentialValidationError

from dmn_client import deployment


class DmnCoreProvider(ToolProvider):
    def _validate_credentials(self, credentials):
        """All three app IDs are optional in dmn_core 1.0.0; any non-empty value must be a lower-case 36-char UUID."""
        creds = credentials if isinstance(credentials, dict) else {}
        bad = []
        for k in deployment.KEYS:
            val = creds.get(k)
            if val is None or (isinstance(val, str) and val.strip() == ""):
                continue
            if not (isinstance(val, str) and deployment.APP_ID_RE.fullmatch(val)):
                bad.append(k)
        if bad:
            raise ToolProviderCredentialValidationError(
                "已填写的应用编号须为小写 36 位 UUID（形如 00000000-0000-4000-8000-000000000000）："
                + "、".join(bad)
            )
