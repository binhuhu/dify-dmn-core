"""S-Grade OMG DMN XML bridge over native DMN tables (supports direct table_name export from KVBundleStore)."""

import json

from dify_plugin import Tool

from dmn_client.deployment import configured
from dmn_client.dmn_core_tools import invoke_xml_bridge


class DmnXmlBridgeTool(Tool):
    @configured
    def _invoke(self, tool_parameters):
        result = invoke_xml_bridge(self.session.storage, tool_parameters)
        found = result.get("model") or result.get("models")
        yield self.create_json_message(result)
        yield self.create_variable_message("results", result)
        yield self.create_variable_message("status", str(result.get("status", "FAILED")))
        yield self.create_variable_message("dmn_xml", str(result.get("dmn_xml") or ""))
        yield self.create_variable_message(
            "model_json", json.dumps(found, ensure_ascii=False) if found else ""
        )
