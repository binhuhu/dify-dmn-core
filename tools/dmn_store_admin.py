"""S-Grade controlled KVBundleStore governance tool (drafts, diff, atomic publish, canary, 1s rollback, backup, GC)."""

import json

from dify_plugin import Tool

from dmn_client.deployment import configured
from dmn_client.dmn_core_tools import invoke_store_admin


class DmnStoreAdminTool(Tool):
    @configured
    def _invoke(self, tool_parameters):
        app_id = getattr(self.session, "app_id", None)
        result = invoke_store_admin(self.session.storage, tool_parameters, app_id=app_id)
        yield self.create_json_message(result)
        yield self.create_variable_message("results", result)
        yield self.create_variable_message("status_code", int(result.get("status_code", 200)))
        yield self.create_variable_message("result_json", json.dumps(result, ensure_ascii=False))
