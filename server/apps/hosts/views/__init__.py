"""apps.hosts.views, split by concern (sprint M5). Every name the old module had is
importable from here as before. A routed view has to be named on the matching
import line below for urls.py to find it as ``views.<name>``; an endpoint added
to a module without that line resolves to nothing at request time."""
from ._common import *  # noqa: F401,F403
from .agent import register, checkin, transport_ack, host_poll, check_pending  # noqa: F401
from .hosts import host_list, agent_versions, host_detail, host_pin, host_approve, host_bulk_approve, host_agent_key_renew, host_agent_key_revoke, host_agent_key_allow, host_reject, host_tags, host_depends_on, host_lifecycle, host_lifecycle_refresh, host_update_agent, host_wake, host_rdp, unmanaged_devices, unmanaged_device_detail, device_checks, device_check_detail, device_check_results, device_check_interfaces, device_check_interface, ad_config, ad_sync_now  # noqa: F401
from .inventory import tag_index, inventory_list, inventory_detail, host_stacks, host_containers, docker_overview  # noqa: F401
from .firewall import host_firewall, host_firewall_refresh, host_firewall_apply  # noqa: F401
from .tags import tag_collection, tag_detail  # noqa: F401
from .discovery import discovery_pollers, discovery_scans, discovery_scan, discovery_adopt  # noqa: F401
from .lockdown import host_lock, host_unlock, host_wipe_request, host_wipe_approve  # noqa: F401
from .security import security_requirement_index, security_requirement_detail, security_posture_csv  # noqa: F401
from .lifecycle import lifecycle_csv  # noqa: F401
