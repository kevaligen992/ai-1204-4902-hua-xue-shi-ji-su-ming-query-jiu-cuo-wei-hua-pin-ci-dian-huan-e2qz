"""``multi_campus_compliance`` 兼容别名模块。

规范实现位于 :mod:`lab_cas_query.multi_campus_joint_defense`。
"""

from lab_cas_query.multi_campus_joint_defense import *  # noqa: F401,F403
from lab_cas_query.multi_campus_joint_defense import (  # noqa: F401
    MultiCampusJointDefenseService as MultiCampusComplianceService,
)
from lab_cas_query.multi_campus_joint_defense import (  # noqa: F401
    ComplianceOrderResult as CampusComplianceOrder,
)
from lab_cas_query.multi_campus_joint_defense import (  # noqa: F401
    ComplianceReceipt as CampusComplianceReceipt,
)
