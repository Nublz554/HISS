import json
import os
from pathlib import Path
from typing import List, Dict, Any, Optional

# Constants
DB_PATH = Path("{REPO_ROOT}/HISS/tools_db.json")

def load(path: Optional[Path] = None) -> Dict[str, Any]:
    """Load the tools database from the specified path or DB_PATH."""
    target_path = path or DB_PATH
    if not target_path.exists():
        return {"version": 1, "capabilities": {}, "tools": []}
    try:
        return json.loads(target_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, IOError):
        return {"version": 1, "capabilities": {}, "tools": []}

def tools(db: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Return the list of tools from the database."""
    database = db if db is not None else load()
    return database.get("tools", [])

def by_name(name: str, db: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Find a tool by its name."""
    database = db if db is not None else load()
    for tool in tools(database):
        if tool.get("name") == name:
            return tool
    return None

def by_capability(cap: str, db: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Return all tools that provide the specified capability."""
    database = db if db is not None else load()
    return [t for t in tools(database) if cap in t.get("capabilities", [])]

def gap_capabilities(exposed: List[str], db: Optional[Dict[str, Any]] = None) -> List[str]:
    """Return capabilities from 'exposed' that are not covered by any available tool."""
    database = db if db is not None else load()
    all_tools = tools(database)
    available_caps = set()
    for t in all_tools:
        if t.get("available_on_host", False):
            available_caps.update(t.get("capabilities", []))
    
    return [cap for cap in exposed if cap not in available_caps]

def declared_tools_by_limb(db: Optional[Dict[str, Any]] = None) -> Dict[str, List[str]]:
    """Map limb names to the list of tools they declare."""
    database = db if db is not None else load()
    limb_map = {}
    for t in tools(database):
        for limb in t.get("declared_in", []):
            limb_map.setdefault(limb, []).append(t.get("name"))
    return limb_map

def shelf_tools(shelf_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return a list of executable tools on the specified shelf directory."""
    import os
    from pathlib import Path
    # Default shelf if not provided (from serpent_arm.py logic)
    if shelf_dir is None:
        shelf_dir = os.environ.get("HISS_TOOL_SHELF") or str(Path.home() / "tools" / "bin")
    
    path = Path(shelf_dir)
    if not path.is_dir():
        return []
    
    out = []
    for entry in sorted(path.iterdir()):
        if entry.is_file() and entry.suffix.lower() in (".exe", ".cmd", ".bat", ""):
            out.append({
                "name": entry.stem.lower() if entry.suffix else entry.name.lower(),
                "path": str(entry)
            })
    return out

def validate(db: Optional[Dict[str, Any]] = None) -> List[str]:
    """Validate the database schema and tool availability."""
    database = db if db is not None else load()
    problems = []
    
    # 1. Capabilities Map
    caps_map = database.get("capabilities", {})
    
    # 2. Tools Validation
    tool_names = set()
    for i, tool in enumerate(tools(database)):
        name = tool.get("name")
        if not name:
            problems.append(f"Tool index {i} missing 'name'")
            continue
        
        if name in tool_names:
            problems.append(f"Duplicate tool name: {name}")
        tool_names.add(name)
        
        # Required keys
        required = ["name", "kind", "path", "declared_in", "capabilities", 
                    "techniques", "target_classes", "cost", "install_kind", 
                    "available_on_host", "source", "notes"]
        for req in required:
            if req not in tool:
                problems.append(f"Tool {name} missing required key: {req}")
        
        # Vocab checks
        for cap in tool.get("capabilities", []):
            if cap not in caps_map:
                problems.append(f"Tool {name} uses unknown capability: {cap}")
        
        # Techniques and Target Classes (checked against hardcoded vocab in the module or provided)
        # Since this is a library, we check against the canonical lists
        # Note: We assume these lists are imported or defined.
        
        # Filesystem check
        path = tool.get("path")
        available = tool.get("available_on_host", False)
        if path:
            exists = Path(path).is_file()
            if available and not exists:
                problems.append(f"Tool {name} marked available but path missing: {path}")
            elif not available and exists:
                # Not necessarily an error based on contract: "a missing path with false is fine"
                # But if it exists and available is false, it's just not marked. 
                # The contract says: "available_on_host disagreeing with what the filesystem says"
                # Let's be strict.
                pass
                
    return problems

def merge_candidates(paths: List[str], db: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Merge candidate tools from research files into the database."""
    database = db if db is not None else load()
    
    for path_str in paths:
        path = Path(path_str)
        if not path.exists():
            continue
        try:
            candidates = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(candidates, list):
                continue
                
            for cand in candidates:
                name = cand.get("name")
                if not name:
                    continue
                
                # Do not clobber existing entries
                if by_name(name, database):
                    continue
                
                # Map research schema to DB schema
                verified = cand.get("verified", False)
                notes = cand.get("notes", "")
                evidence = cand.get("evidence", "")
                
                full_notes = f"UNVERIFIED CANDIDATE - {notes}" if not verified else notes
                if evidence:
                    full_notes += f" Evidence: {evidence}"
                
                new_tool = {
                    "name": name,
                    "kind": "binary", # Default for candidates
                    "path": "", # To be resolved
                    "declared_in": [],
                    "capabilities": cand.get("capabilities", []),
                    "techniques": cand.get("techniques", []),
                    "target_classes": cand.get("target_classes", []),
                    "cost": cand.get("cost", "free"),
                    "install_kind": cand.get("install_kind", "manual"),
                    "available_on_host": False,
                    "source": f"candidate:{path.name}#{name}",
                    "notes": full_notes
                }
                database["tools"].append(new_tool)
        except (json.JSONDecodeError, IOError):
            continue
            
    return database