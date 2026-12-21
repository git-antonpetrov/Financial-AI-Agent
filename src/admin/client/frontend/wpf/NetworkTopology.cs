namespace FinancialAdmin;

/// <summary>Хранит модели представления топологии сетей Docker, сформированные локальным сервисом.</summary>
public sealed partial class MainWindow
{
    private const string OutsideNetwork = "_outside";

    /// <summary>Описывает интерфейс контейнера или внешний узел на карте топологии.</summary>
    private sealed record MapNode(
        string Id,
        string? Network,
        string Service,
        string Container,
        string State,
        string Health,
        int Restarts = 0,
        int? ExitCode = null,
        bool LogsAvailable = false,
        bool Fault = false,
        bool External = false,
        bool Ingress = false,
        string? LabelRu = null,
        string? LabelEn = null);

    /// <summary>Описывает сетевую группу, её подсети и состав узлов.</summary>
    private sealed record MapZone(
        string? Name,
        string Kind,
        bool? Internal,
        string[] Subnets,
        MapNode[] Nodes);

    /// <summary>Описывает направленный маршрут между двумя узлами карты.</summary>
    private sealed record MapRoute(
        string FromId,
        string ToId,
        string FromService,
        string ToService,
        string FromContainer,
        string ToContainer,
        string? FromNetwork,
        string? ToNetwork,
        int? Port,
        int Observed,
        bool Expected,
        bool Documented,
        string? Protocol = null,
        string? Ru = null,
        string? En = null,
        string? Boundary = null,
        string Tone = "documented_only");

    /// <summary>Содержит готовую топологию и метаданные наблюдения TCP от локального сервиса.</summary>
    private sealed record MapTopology(
        bool Available,
        string Status,
        bool Stale,
        string? CapturedAt,
        string? TcpStatus,
        bool PartialTcp,
        int? UnattributedTcp,
        bool CatalogAvailable,
        bool HasObservedLinks,
        bool EnclaveActive,
        MapZone[] Zones,
        MapRoute[] Routes,
        int UnexpectedLinksCount = 0);
}
