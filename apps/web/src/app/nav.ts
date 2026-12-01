import {
    Activity,
    BookOpenCheck,
    Bot,
    Gauge,
    Globe,
    type LucideIcon,
    Monitor,
    Network,
    ScrollText,
    ServerCog,
    ShieldBan,
    Sparkles,
    UserCircle,
    Users,
    Waypoints,
} from "lucide-react";

export interface NavItem {
    title: string;
    to: string;
    icon: LucideIcon;
    adminOnly?: boolean;
    disabled?: boolean;
    badge?: string;
    keywords?: string[];
}

export interface NavGroup {
    title: string;
    items: NavItem[];
}

export const NAV: NavGroup[] = [
    {
        title: "Monitor",
        items: [
            { title: "Overview", to: "/", icon: Gauge, keywords: ["dashboard", "stats", "home"] },
            { title: "Live", to: "/live", icon: Activity, keywords: ["stream", "realtime", "feed"] },
            {
                title: "Logs",
                to: "/logs",
                icon: ScrollText,
                keywords: ["history", "dns", "proxy", "certificates"],
            },
            { title: "Clients", to: "/clients", icon: Monitor, keywords: ["devices", "hosts"] },
        ],
    },
    {
        title: "Protect",
        items: [
            {
                title: "Blocklists",
                to: "/blocklists",
                icon: ShieldBan,
                keywords: ["block", "domains", "sources"],
            },
            { title: "Adaptive", to: "/adaptive", icon: Sparkles, keywords: ["suggestions", "heuristics"] },
            {
                title: "Policies",
                to: "/policies",
                icon: BookOpenCheck,
                keywords: ["profiles", "schedules", "kids"],
            },
        ],
    },
    {
        title: "Network",
        items: [
            { title: "DNS", to: "/dns", icon: Globe, keywords: ["upstreams", "safesearch"] },
            { title: "Proxy", to: "/proxy", icon: Waypoints, keywords: ["https", "interception"] },
        ],
    },
    {
        title: "Admin",
        items: [
            { title: "Users", to: "/users", icon: Users, adminOnly: true, keywords: ["accounts", "roles"] },
            { title: "Audit", to: "/audit", icon: Network, adminOnly: true, keywords: ["events", "trail"] },
            {
                title: "System",
                to: "/system",
                icon: ServerCog,
                adminOnly: true,
                keywords: ["engine", "self-audit", "settings"],
            },
        ],
    },
];

export const ACCOUNT_ITEM: NavItem = {
    title: "Account",
    to: "/account",
    icon: UserCircle,
    keywords: ["password", "sessions"],
};
export const ANALYST_ITEM: NavItem = {
    title: "AI Analyst",
    to: "/analyst",
    icon: Bot,
    disabled: true,
    badge: "Soon",
};

export function visibleNav(isAdmin: boolean): NavGroup[] {
    return NAV.map((group) => ({
        ...group,
        items: group.items.filter((item) => isAdmin || !item.adminOnly),
    })).filter((group) => group.items.length > 0);
}
