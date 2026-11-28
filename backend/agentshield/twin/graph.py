import networkx as nx

from agentshield.twin.model import EnvironmentState

DEPENDS_ON = "depends_on"


def relation_graph(state: EnvironmentState, relation: str = DEPENDS_ON) -> nx.DiGraph:
    graph = nx.DiGraph()
    graph.add_nodes_from(state.resources)
    for source, target in state.edges(relation):
        graph.add_node(target, missing=target not in state.resources)
        graph.add_edge(source, target)
    return graph


def dependents(state: EnvironmentState, key: str, relation: str = DEPENDS_ON) -> frozenset[str]:
    """Everything that transitively depends on `key`."""
    graph = relation_graph(state, relation)
    return frozenset(nx.ancestors(graph, key)) if key in graph else frozenset()


def dependencies(state: EnvironmentState, key: str, relation: str = DEPENDS_ON) -> frozenset[str]:
    graph = relation_graph(state, relation)
    return frozenset(nx.descendants(graph, key)) if key in graph else frozenset()


def validate_state(state: EnvironmentState, relation: str = DEPENDS_ON) -> list[str]:
    try:
        cycle = nx.find_cycle(relation_graph(state, relation))
    except nx.NetworkXNoCycle:
        return []
    return [f"{relation} cycle: " + " -> ".join(edge[0] for edge in cycle)]
