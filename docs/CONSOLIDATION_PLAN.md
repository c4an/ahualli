# Script Consolidation Plan

## Current Scripts Analysis

### Core Scripts (Keep)
1. **create_url_list.py** - PDF URL harvesting from conferences
2. **artifact_gen.py** - PDF analysis and intelligence extraction  
3. **ahualli_internal_orchestrator.py** - Automated penetration testing
4. **ahualli_enhanced.py** - Enhanced workflow generator with conference data

### Redundant Scripts (Remove)
1. **ahualli_consolidate.py** - Duplicate of ahualli_master_knowledge_conferences.py
2. **ahualli_master_knowledge_conferences.py** - Functionality moved to ahualli_enhanced.py
3. **ahualli.py** - Superseded by ahualli_enhanced.py
4. **enhance_workflow.py** - Functionality integrated into ahualli_enhanced.py
5. **extract_techniques.py** - Basic technique extraction, functionality integrated
6. **new_handlers_template.py** - Template code, integrated into orchestrator

### Documentation/Templates (Keep but organize)
1. **ENHANCED_ORCHESTRATOR_README.md**
2. **WORKFLOW_IMPROVEMENT_GUIDE.md**

## Consolidation Actions
1. Remove 6 redundant scripts
2. Update requirements.txt with all dependencies
3. Update README.md with consolidated workflow
4. Clean up generated files and organize structure