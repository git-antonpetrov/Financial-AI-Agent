namespace FinancialAdmin.Desktop;

internal enum Route { Login, Enrollment, Station, ModelInstall, Overview, Uploads, Requests, Catalog, Audit, Monitoring, Network }

/// <summary>Предоставляет допустимые маршруты и уничтожает предыдущую модель при переходе.</summary>
internal sealed class ShellViewModel : IDisposable
{
    public Route? Current { get; private set; }
    public PageViewModel? Active { get; private set; }

    internal static Dictionary<Route, string> Routes(bool signedIn, DesktopText text) => signedIn
        ? new()
        {
            [Route.Overview] = text.Overview, [Route.Station] = text.Station, [Route.ModelInstall] = text.ModelInstall,
            [Route.Uploads] = text.Uploads, [Route.Requests] = text.Requests,
            [Route.Catalog] = text.Catalog, [Route.Audit] = text.Audit,
            [Route.Monitoring] = text.Monitoring, [Route.Network] = text.Network,
            [Route.Enrollment] = text.Enrollment
        }
        : new()
        {
            [Route.Login] = text.Login, [Route.Enrollment] = text.Enrollment,
            [Route.Station] = text.Station, [Route.ModelInstall] = text.ModelInstall
        };

    internal void Select(Route? route, PageViewModel? next)
    {
        Active?.Dispose();
        Current = route;
        Active = next;
    }

    public void Dispose() => Select(null, null);
}
