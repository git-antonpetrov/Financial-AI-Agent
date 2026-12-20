namespace FinancialAdmin;

public sealed partial class MainWindow
{
    /// <summary>Отличает интерфейсы одного контейнера в разных виртуальных сетях.</summary>
    private sealed record MapNode(string? Network, ContainerInfo Info, bool External = false, bool Ingress = false,
        string? LabelRu = null, string? LabelEn = null);
    /// <summary>Сохраняет назначение группы и фактическое членство из снимка.</summary>
    private sealed record MapZone(string? Name, Network? Docker, MapNode[] Nodes);
    /// <summary>Описывает направленный канал, а не возможность маршрутизации в подсети.</summary>
    private sealed record MapRoute(MapNode From, MapNode To, int? Port, int Observed, DocumentedLink? Reference, bool CatalogAvailable = true);
    /// <summary>Описывает ожидаемый протокол, который сам по себе не подтверждает защиту трафика.</summary>
    private sealed record DocumentedLink(string From, string To, string? Network, int? Port, string Protocol, string Ru, string En, string? Boundary = null,
        string? LabelRu = null, string? LabelEn = null);
    /// <summary>Хранит данные единого полотна в стабильном порядке.</summary>
    private sealed record MapTopology(MapZone[] Zones, MapRoute[] Routes, bool CatalogAvailable);

    private const string OutsideNetwork = "_outside";

    /// <summary>Отбрасывает несовместимый справочник, сохраняя основной снимок мониторинга.</summary>
    private static DocumentedLink[]? ReadNetworkCatalog(JsonElement? value)
    {
        if (value is not { ValueKind: JsonValueKind.Array } array || array.GetArrayLength() > 160) return null;
        try
        {
            var links = array.Deserialize<DocumentedLink[]>(DashboardJson);
            return links?.Any(link => link is null || string.IsNullOrWhiteSpace(link.From)
                || string.IsNullOrWhiteSpace(link.To) || (link.Network is null) != (link.Port is null)
                || (link.Port is < 1 or > 65535) || (link.Boundary is not null and not ("ingress" or "egress"))
                || (link.Boundary is not null && link.Port is null)) == true ? null : links;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Объединяет состояние Docker и каталог связей без предположений на основе общих подсетей.</summary>
    private static MapTopology BuildMap(Snapshot snapshot, DocumentedLink[]? catalog)
    {
        string[] priority =
        [
            "edge_net", "admin_net", "agent_runtime_net", "connectors_net",
            "rag_api_net", "runtime_pg_net", "data_net", "vertex_net", "pki_net"
        ];
        var known = snapshot.Networks.Select(network => network.Name).ToHashSet(StringComparer.Ordinal);
        var zones = snapshot.Networks.OrderBy(network =>
            Array.IndexOf(priority, network.Name) is var index && index >= 0 ? index : priority.Length)
            .ThenBy(network => network.Name, StringComparer.Ordinal)
            .Select(network => new MapZone(network.Name, network, Nodes(network.Name,
                snapshot.Services.Where(service => service.Networks.Contains(network.Name)))))
            .ToList();
        ContainerInfo? detachedIssuer = null;
        int pkiZone = zones.FindIndex(zone => zone.Name == "pki_net");
        if (pkiZone >= 0 && !zones[pkiZone].Nodes.Any(node => node.Info.Service == "root-ca"))
        {
            var issuer = snapshot.Services.FirstOrDefault(service => service.Service == "root-ca");
            if (issuer is null || issuer.State != "running" && !issuer.Networks.Any(known.Contains))
            {
                detachedIssuer = issuer;
                var planned = issuer ?? new ContainerInfo("root-ca", "root-ca", "missing", "none", 0, [], false);
                zones[pkiZone] = zones[pkiZone] with { Nodes = [..zones[pkiZone].Nodes, new("pki_net", planned)] };
            }
        }
        var isolated = Nodes(null, snapshot.Services.Where(service => service != detachedIssuer && !service.Networks.Any(known.Contains)));
        if (isolated.Length > 0) zones.Add(new(null, null, isolated));

        var nodes = zones.SelectMany(zone => zone.Nodes).Where(node => node.Info.State == "running").ToArray();
        var interfaces = nodes.ToLookup(node => (node.Network, node.Info.Container));
        var services = nodes.ToLookup(node => node.Info.Service);
        var routes = new Dictionary<(MapNode From, MapNode To, int? Port), MapRoute>();
        foreach (var sample in snapshot.Links)
        {
            if (sample.SourceNetwork is null || sample.TargetNetwork is null
                || sample.SourceContainer is null || sample.TargetContainer is null) continue;
            foreach (var from in interfaces[(sample.SourceNetwork, sample.SourceContainer)])
            foreach (var to in interfaces[(sample.TargetNetwork, sample.TargetContainer)])
            {
                var key = (from, to, (int?)sample.Port);
                var count = sample.Connections + (routes.GetValueOrDefault(key)?.Observed ?? 0);
                routes[key] = new(from, to, sample.Port, count, null, catalog is not null);
            }
        }

        var external = new Dictionary<(string Name, bool Ingress), MapNode>();
        foreach (var reference in catalog ?? [])
        {
            if (reference.Boundary is "ingress" or "egress")
            {
                bool ingress = reference.Boundary == "ingress";
                string service = ingress ? reference.To : reference.From;
                string outside = ingress ? reference.From : reference.To;
                foreach (var node in services[service].Where(node => node.Network == reference.Network))
                {
                    if (!external.TryGetValue((outside, ingress), out var endpoint))
                    {
                        endpoint = new(OutsideNetwork, new(outside, outside, "", "none", 0, [], false),
                            true, ingress, reference.LabelRu, reference.LabelEn);
                        external.Add((outside, ingress), endpoint);
                    }
                    var (origin, destination) = ingress ? (endpoint, node) : (node, endpoint);
                    routes[(origin, destination, reference.Port)] = new(origin, destination, reference.Port, 0, reference);
                }
                continue;
            }
            foreach (var from in services[reference.From].Where(node =>
                reference.Port is null ? IsSocketEndpoint(node) : node.Network == reference.Network))
            foreach (var to in services[reference.To].Where(node => node.Network == reference.Network))
            {
                var key = (from, to, reference.Port);
                routes[key] = new(from, to, reference.Port, routes.GetValueOrDefault(key)?.Observed ?? 0, reference);
            }
        }
        if (external.Count != 0) zones.Add(new(OutsideNetwork, null, external.Values.ToArray()));
        return new(zones.ToArray(), routes.Values
            .OrderBy(edge => edge.From.Info.Container, StringComparer.Ordinal)
            .ThenBy(edge => edge.To.Info.Container, StringComparer.Ordinal)
            .ThenBy(edge => edge.From.Network, StringComparer.Ordinal)
            .ThenBy(edge => edge.To.Network, StringComparer.Ordinal).ThenBy(edge => edge.Port).ToArray(), catalog is not null);
    }

    /// <summary>Возвращает отдельный узел для каждого фактического интерфейса.</summary>
    private static MapNode[] Nodes(string? network, IEnumerable<ContainerInfo> services) =>
        services.OrderBy(service => service.Container, StringComparer.Ordinal)
            .Select(service => new MapNode(network, service)).ToArray();

    /// <summary>Выбирает только одно представление контейнера для стрелки Unix-сокета.</summary>
    private static bool IsSocketEndpoint(MapNode node) => node.Info.Service switch
    {
        "agent-runtime" => node.Network is "agent_runtime_net",
        "app-server" => node.Network is "admin_net",
        _ => node.Network is null
    };
}
