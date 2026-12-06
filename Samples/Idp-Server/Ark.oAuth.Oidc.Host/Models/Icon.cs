using Microsoft.AspNetCore.Html;

namespace Ark.oAuth.Oidc.Host.Models
{
    /// <summary>
    /// Stroke icons on a 24px grid, drawn inline so the public pages need no icon font and no CDN.
    /// Every path here is a constant of this file; nothing a visitor or an operator typed reaches it.
    /// </summary>
    public static class Icon
    {
        private static readonly Dictionary<string, string> Paths = new()
        {
            ["key"] = "<circle cx='8' cy='15' r='4'/><path d='m10.8 12.2 9.2-9.2M17 6l3 3M14 9l2 2'/>",
            ["refresh"] = "<path d='M20 11a8 8 0 0 0-14.9-4M4 4v4h4M4 13a8 8 0 0 0 14.9 4M20 20v-4h-4'/>",
            ["server"] = "<rect x='3' y='4' width='18' height='7' rx='2'/><rect x='3' y='13' width='18' height='7' rx='2'/><path d='M7 7.5h.01M7 16.5h.01'/>",
            ["tv"] = "<rect x='2' y='4' width='20' height='13' rx='2'/><path d='M8 21h8M12 17v4'/>",
            ["upload"] = "<path d='M12 16V4M7 9l5-5 5 5M4 20h16'/>",
            ["plus"] = "<rect x='3' y='3' width='18' height='18' rx='3'/><path d='M12 8v8M8 12h8'/>",
            ["search"] = "<circle cx='11' cy='11' r='7'/><path d='m20 20-4-4'/>",
            ["globe"] = "<circle cx='12' cy='12' r='9'/><path d='M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18'/>",
            ["logout"] = "<path d='M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9'/>",
            ["badge"] = "<rect x='3' y='5' width='18' height='14' rx='2'/><circle cx='9' cy='12' r='2.5'/><path d='M14 10h4M14 14h3'/>",
            ["shield"] = "<path d='M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z'/><path d='m9 12 2 2 4-4'/>",
            ["database"] = "<ellipse cx='12' cy='5' rx='8' ry='3'/><path d='M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3'/>",
            ["layers"] = "<path d='m12 3 9 5-9 5-9-5z'/><path d='m3 13 9 5 9-5'/>",
            ["layout"] = "<rect x='3' y='3' width='18' height='18' rx='2'/><path d='M3 9h18M9 9v12'/>",
            ["users"] = "<circle cx='9' cy='8' r='3.5'/><path d='M2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 7M18 14a6 6 0 0 1 3.5 6'/>",
            ["zap"] = "<path d='M13 2 4 14h7l-1 8 9-12h-7z'/>",
            ["lock"] = "<rect x='4' y='11' width='16' height='10' rx='2'/><path d='M8 11V7a4 4 0 0 1 8 0v4'/>",
            ["copy"] = "<rect x='9' y='9' width='12' height='12' rx='2'/><path d='M5 15V5a2 2 0 0 1 2-2h10'/>",
            ["code"] = "<path d='m8 6-6 6 6 6M16 6l6 6-6 6'/>",
            ["arrow"] = "<path d='M5 12h14M13 6l6 6-6 6'/>",
            ["out"] = "<path d='M7 17 17 7M8 7h9v9'/>",
            ["book"] = "<path d='M4 19V5a2 2 0 0 1 2-2h14v16H6a2 2 0 0 0-2 2zm0 0a2 2 0 0 0 2 2h14'/>",
            ["terminal"] = "<rect x='3' y='4' width='18' height='16' rx='2'/><path d='m7 9 3 3-3 3M13 15h4'/>",
            ["alert"] = "<path d='M12 3 2 20h20z'/><path d='M12 10v4M12 17h.01'/>",
            ["check"] = "<path d='m5 12.5 4.5 4.5L19 7.5'/>",
            ["checkdoc"] = "<path d='M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z'/><path d='M14 3v5h5M9 14.5l2 2 4-4'/>",
            ["gauge"] = "<path d='M4 18a9 9 0 1 1 16 0'/><path d='m12 14 4-5'/><circle cx='12' cy='14' r='1.4'/>",
            ["compass"] = "<circle cx='12' cy='12' r='9'/><path d='m15.5 8.5-2 5-5 2 2-5z'/>",
            ["bot"] = "<rect x='4' y='8' width='16' height='11' rx='3'/><path d='M12 8V4M9 13h.01M15 13h.01M9.5 16h5M2 13v2M22 13v2'/><circle cx='12' cy='3.5' r='1'/>",
            ["plug"] = "<path d='M9 3v5M15 3v5M7 8h10v3a5 5 0 0 1-10 0zM12 16v5'/>",
            ["bell"] = "<path d='M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15zM10 20a2 2 0 0 0 4 0'/>",
            ["scroll"] = "<path d='M6 4h11a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-1h10v1M9 8h6M9 12h6'/>",
            ["archive"] = "<rect x='3' y='4' width='18' height='5' rx='1.5'/><path d='M5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9M10 13h4'/>",
            ["swap"] = "<path d='M4 8h14l-3-3M20 16H6l3 3'/>",
            ["palette"] = "<path d='M12 3a9 9 0 1 0 0 18c1.5 0 2-1 2-2s-.5-1.5-.5-2.5S14 15 15 15h2a4 4 0 0 0 4-4c0-4.4-4-8-9-8z'/><path d='M7.5 12h.01M9.5 8h.01M14.5 7.5h.01'/>",
            ["sparkle"] = "<path d='M12 3v4M12 17v4M3 12h4M17 12h4M6 6l2.5 2.5M15.5 15.5 18 18M18 6l-2.5 2.5M8.5 15.5 6 18'/>",
            ["user"] = "<circle cx='12' cy='8' r='4'/><path d='M4 21a8 8 0 0 1 16 0'/>",
            ["app"] = "<rect x='3' y='4' width='18' height='16' rx='2'/><path d='M3 9h18M7 6.5h.01M10 6.5h.01'/>",
            ["play"] = "<path d='M7 4.5v15l12-7.5z'/>"
        };

        public static IHtmlContent Svg(string name, string cls = "lp-i") =>
            new HtmlString(
                $"<svg class=\"{cls}\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" " +
                $"stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\">{Paths[name]}</svg>");
    }
}
