namespace FinancialAdmin;

/// <summary>Разводит ортогональные связи по промежуткам, учитывая карточки и занятые полосы.</summary>
internal sealed class MapRouting(Rect[] obstacles, double width, double height, Rect[] frames)
{
    private enum Side { Left, Right, Top, Bottom }

    private readonly List<(Point A, Point B)> occupied = [];

    /// <summary>Выбирает короткий маршрут, не перекрывающий подписи и уже занятые полосы.</summary>
    public Point[] Route(Rect source, Rect target, int lane, bool preferMiddle)
    {
        double spread = (lane % 7 - 3) * 4;
        double clearance = 16 + lane % 9 * 3;
        Point[]? best = null;
        double score = double.PositiveInfinity;
        var blockers = obstacles.Where(box => box != source && box != target).ToArray();
        var xGuides = blockers.SelectMany(rect => new[] { rect.Left - 13, rect.Right + 13 })
            .Concat(frames.SelectMany(rect => new[] { rect.Left - 22, rect.Right + 22 })).Distinct().ToArray();
        var yGuides = blockers.SelectMany(rect => new[] { rect.Top - 13, rect.Bottom + 13 })
            .Concat(frames.SelectMany(rect => new[] { rect.Top - 22, rect.Bottom + 22 })).Distinct().ToArray();

        foreach (Side from in Enum.GetValues<Side>())
        foreach (Side to in Enum.GetValues<Side>())
        {
            if (source == target && from == to) continue;
            Point start = Port(source, from, spread);
            Point tip = Port(target, to, -spread);
            Point a = start + Direction(from) * clearance;
            Point b = tip + Direction(to) * clearance;
            double bias = preferMiddle && (from != Side.Right || to != Side.Left) ? 105 : 0;

            Offer([start, a, new(a.X, b.Y), b, tip], bias);
            Offer([start, a, new(b.X, a.Y), b, tip], bias);
            foreach (double x in CandidateLanes(a.X, b.X, width, spread,
                         xGuides))
                Offer([start, a, new(x, a.Y), new(x, b.Y), b, tip], bias);
            foreach (double y in CandidateLanes(a.Y, b.Y, height, spread,
                         yGuides))
                Offer([start, a, new(a.X, y), new(b.X, y), b, tip], bias);
        }

        best ??= [Port(source, Side.Right, spread), Port(target, Side.Left, -spread)];
        for (int index = 1; index < best.Length; index++)
            occupied.Add((best[index - 1], best[index]));
        return best;

        void Offer(Point[] route, double bias)
        {
            var segments = route.Where((point, index) => index == 0 || point != route[index - 1]).ToArray();
            for (int index = 2; index < segments.Length; index++)
            {
                Vector before = segments[index - 1] - segments[index - 2];
                Vector after = segments[index] - segments[index - 1];
                if (Vector.CrossProduct(before, after) == 0 && Vector.Multiply(before, after) < 0) return;
            }
            double cost = bias;
            for (int index = 1; index < route.Length; index++)
            {
                Point p = route[index - 1];
                Point q = route[index];
                if (p == q) continue;
                cost += (p - q).Length + 12;
                if (index > 1 && Cuts(p, q, source) || index < route.Length - 1 && Cuts(p, q, target))
                    cost += 22000;
                foreach (var box in blockers)
                    if (Cuts(p, q, box)) cost += 21000;
                foreach (var frame in frames) cost += FrameProximity(p, q, frame);
                foreach (var existing in occupied.TakeLast(180))
                    cost += Congestion(p, q, existing.A, existing.B);
                if (cost >= score) return;
            }
            score = cost;
            best = segments;
        }
    }

    /// <summary>Предлагает оси между узлами и вдоль свободных рёбер карточек.</summary>
    private static IEnumerable<double> CandidateLanes(double a, double b, double limit, double spread, IEnumerable<double> boundaries) =>
        boundaries.Append((a + b) / 2 + spread).Append(10 + Math.Abs(spread)).Append(limit - 10 - Math.Abs(spread))
            .Where(value => value > 4 && value < limit - 4).Distinct();

    /// <summary>Смещает начало и конец стрелки по грани, не заходя в скруглённые углы.</summary>
    private static Point Port(Rect box, Side side, double shift) => side switch
    {
        Side.Left => new(box.Left, box.Top + box.Height / 2 + shift),
        Side.Right => new(box.Right, box.Top + box.Height / 2 + shift),
        Side.Top => new(box.Left + box.Width / 2 + shift * 2, box.Top),
        _ => new(box.Left + box.Width / 2 + shift * 2, box.Bottom)
    };

    /// <summary>Указывает направление от границы карточки наружу.</summary>
    private static Vector Direction(Side side) => side switch
    {
        Side.Left => new(-1, 0), Side.Right => new(1, 0), Side.Top => new(0, -1), _ => new(0, 1)
    };

    /// <summary>Проверяет, пересекает ли сегмент внутреннюю область карточки.</summary>
    private static bool Cuts(Point a, Point b, Rect box) => a.X == b.X
        ? a.X > box.Left && a.X < box.Right && Overlap(a.Y, b.Y, box.Top, box.Bottom) > 0
        : a.Y > box.Top && a.Y < box.Bottom && Overlap(a.X, b.X, box.Left, box.Right) > 0;

    /// <summary>Отводит длинные параллельные линии от рамки, не препятствуя её пересечению.</summary>
    private static double FrameProximity(Point a, Point b, Rect frame)
    {
        const double clearance = 17;
        bool vertical = a.X == b.X;
        double distance = vertical
            ? Math.Min(Math.Abs(a.X - frame.Left), Math.Abs(a.X - frame.Right))
            : Math.Min(Math.Abs(a.Y - frame.Top), Math.Abs(a.Y - frame.Bottom));
        if (distance >= clearance) return 0;
        double shared = vertical ? Overlap(a.Y, b.Y, frame.Top, frame.Bottom)
            : Overlap(a.X, b.X, frame.Left, frame.Right);
        return shared * 3.5 * (1 - distance / clearance);
    }

    /// <summary>Сильнее штрафует наложение линий, чем одно читаемое пересечение.</summary>
    private static double Congestion(Point a, Point b, Point c, Point d)
    {
        bool vertical = a.X == b.X;
        if (vertical == (c.X == d.X))
        {
            double distance = vertical ? Math.Abs(a.X - c.X) : Math.Abs(a.Y - c.Y);
            if (distance >= 8) return 0;
            double length = vertical ? Overlap(a.Y, b.Y, c.Y, d.Y) : Overlap(a.X, b.X, c.X, d.X);
            return length * (distance < 2 ? 1.7 : .65);
        }

        if (vertical) (a, b, c, d) = (c, d, a, b);
        return c.X > Math.Min(a.X, b.X) && c.X < Math.Max(a.X, b.X)
            && a.Y > Math.Min(c.Y, d.Y) && a.Y < Math.Max(c.Y, d.Y) ? 19 : 0;
    }

    /// <summary>Считает длину общей части двух отрезков на одной оси.</summary>
    private static double Overlap(double a, double b, double c, double d) =>
        Math.Max(0, Math.Min(Math.Max(a, b), Math.Max(c, d)) - Math.Max(Math.Min(a, b), Math.Min(c, d)));
}
