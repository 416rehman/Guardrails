// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
import { type BadgeVariant } from "@astryxdesign/core/Badge";
import { Banner, type BannerStatus } from "@astryxdesign/core/Banner";
import { Button, type ButtonSize, type ButtonVariant } from "@astryxdesign/core/Button";
import { Card, type CardVariant } from "@astryxdesign/core/Card";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Dialog } from "@astryxdesign/core/Dialog";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FileInput } from "@astryxdesign/core/FileInput";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Kbd } from "@astryxdesign/core/Kbd";
import { Pagination } from "@astryxdesign/core/Pagination";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { Selector, type SelectorOptionData } from "@astryxdesign/core/Selector";
import { HStack, VStack } from "@astryxdesign/core/Stack";
import { Switch } from "@astryxdesign/core/Switch";
import { Heading, Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import {
  Activity,
  AlertCircle,
  AlertOctagon,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Ban,
  Binoculars,
  Box,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Circle,
  CircleOff,
  CircleQuestionMark,
  Clock,
  Code2,
  Cpu,
  Download,
  Eye,
  FileCode2,
  FileJson,
  FileText,
  GitBranch,
  GitFork,
  GitMerge,
  Globe,
  Hand,
  HardDrive,
  HeartPulse,
  Home,
  Info,
  KeyRound,
  Layers,
  LayoutGrid,
  List,
  Lock,
  LogOut,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Pencil,
  Play,
  Plug,
  Plus,
  PlusCircle,
  Quote,
  Radar,
  Radio,
  Redo2,
  RefreshCw,
  Route,
  Search,
  Send,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldHalf,
  ShieldOff,
  SlidersHorizontal,
  Sun,
  Tag,
  Terminal,
  Trash2,
  Undo2,
  User,
  Users,
  X,
  ZoomIn,
  ZoomOut,
  Maximize2,
} from "lucide-react";

export function Badge({
  variant = "neutral",
  label,
  icon,
  children,
  className,
  title,
}: {
  variant?: BadgeVariant;
  label?: ReactNode;
  icon?: ReactNode;
  children?: ReactNode;
  className?: string;
  title?: string;
}) {
  return (
    <span
      className={className ? `grdr-badge ${className}` : "grdr-badge"}
      data-variant={variant}
      title={title}
    >
      {icon ? <span className="grdr-badge-icon" aria-hidden="true">{icon}</span> : null}
      <span>{label ?? children}</span>
    </span>
  );
}

export function StatusInline({
  tone = "neutral",
  icon,
  dot = false,
  dotColor,
  label,
}: {
  tone?: "allow" | "watch" | "ask" | "block" | "neutral";
  icon?: ReactNode;
  dot?: boolean;
  dotColor?: string;
  label: ReactNode;
}) {
  return (
    <span className="grdr-status-inline" data-tone={tone}>
      {dot ? (
        <span
          className="grdr-status-dot"
          style={dotColor ? { backgroundColor: dotColor } : undefined}
          aria-hidden="true"
        />
      ) : null}
      {icon ? <span className="grdr-status-icon" aria-hidden="true">{icon}</span> : null}
      <span>{label}</span>
    </span>
  );
}

export {
  Banner,
  Button,
  Card,
  CheckboxInput,
  DateInput,
  Dialog,
  Divider,
  EmptyState,
  FileInput,
  Heading,
  HStack,
  IconButton,
  Kbd,
  Pagination,
  ProgressBar,
  Selector,
  Switch,
  Text,
  TextInput,
  Tooltip,
  VStack,
};
export type { BadgeVariant, BannerStatus, ButtonSize, ButtonVariant, CardVariant, SelectorOptionData };

export type GrdrIconName =
  | "activity"
  | "alert-circle"
  | "alert-octagon"
  | "alert-triangle"
  | "arrow-left"
  | "arrow-right"
  | "ban"
  | "binoculars"
  | "box"
  | "building"
  | "check"
  | "check-circle"
  | "chevron-down"
  | "chevron-right"
  | "circle"
  | "circle-off"
  | "circle-question-mark"
  | "clock"
  | "code"
  | "cpu"
  | "download"
  | "eye"
  | "file-code"
  | "file-json"
  | "file-text"
  | "git-branch"
  | "git-fork"
  | "git-merge"
  | "globe"
  | "hand"
  | "hard-drive"
  | "heart-pulse"
  | "home"
  | "info"
  | "key-round"
  | "layers"
  | "layout-grid"
  | "list"
  | "lock"
  | "log-out"
  | "moon"
  | "panel-left-close"
  | "panel-left-open"
  | "pencil"
  | "play"
  | "plug"
  | "plus"
  | "plus-circle"
  | "quote"
  | "radar"
  | "radio"
  | "redo"
  | "refresh"
  | "route"
  | "search"
  | "send"
  | "server"
  | "settings"
  | "shield"
  | "shield-alert"
  | "shield-check"
  | "shield-half"
  | "shield-off"
  | "sliders-horizontal"
  | "sun"
  | "tag"
  | "terminal"
  | "trash"
  | "undo"
  | "user"
  | "users"
  | "x"
  | "zoom-in"
  | "zoom-out"
  | "maximize";

export function GrdrIcon({
  name,
  size = 14,
  color,
  ariaLabel,
  mirror,
}: {
  name: GrdrIconName;
  size?: number;
  color?: string;
  ariaLabel?: string;
  mirror?: boolean;
}) {
  const autoMirror =
    mirror ??
    (name === "arrow-left" ||
      name === "arrow-right" ||
      name === "chevron-right" ||
      name === "undo" ||
      name === "redo" ||
      name === "log-out" ||
      name === "send");
  const props = {
    size,
    color,
    className: autoMirror ? "grdr-icon-mirror" : undefined,
    ...(ariaLabel ? { "aria-label": ariaLabel } : { "aria-hidden": true as const }),
  };

  switch (name) {
    case "activity":
      return <Activity {...props} />;
    case "alert-circle":
      return <AlertCircle {...props} />;
    case "alert-octagon":
      return <AlertOctagon {...props} />;
    case "alert-triangle":
      return <AlertTriangle {...props} />;
    case "arrow-left":
      return <ArrowLeft {...props} />;
    case "arrow-right":
      return <ArrowRight {...props} />;
    case "ban":
      return <Ban {...props} />;
    case "binoculars":
      return <Binoculars {...props} />;
    case "box":
      return <Box {...props} />;
    case "building":
      return <Building2 {...props} />;
    case "check":
      return <Check {...props} />;
    case "check-circle":
      return <CheckCircle2 {...props} />;
    case "chevron-down":
      return <ChevronDown {...props} />;
    case "chevron-right":
      return <ChevronRight {...props} />;
    case "circle":
      return <Circle {...props} />;
    case "circle-off":
      return <CircleOff {...props} />;
    case "circle-question-mark":
      return <CircleQuestionMark {...props} />;
    case "clock":
      return <Clock {...props} />;
    case "code":
      return <Code2 {...props} />;
    case "cpu":
      return <Cpu {...props} />;
    case "download":
      return <Download {...props} />;
    case "eye":
      return <Eye {...props} />;
    case "file-code":
      return <FileCode2 {...props} />;
    case "file-json":
      return <FileJson {...props} />;
    case "file-text":
      return <FileText {...props} />;
    case "git-branch":
      return <GitBranch {...props} />;
    case "git-fork":
      return <GitFork {...props} />;
    case "git-merge":
      return <GitMerge {...props} />;
    case "globe":
      return <Globe {...props} />;
    case "hand":
      return <Hand {...props} />;
    case "hard-drive":
      return <HardDrive {...props} />;
    case "heart-pulse":
      return <HeartPulse {...props} />;
    case "home":
      return <Home {...props} />;
    case "info":
      return <Info {...props} />;
    case "key-round":
      return <KeyRound {...props} />;
    case "layers":
      return <Layers {...props} />;
    case "layout-grid":
      return <LayoutGrid {...props} />;
    case "list":
      return <List {...props} />;
    case "lock":
      return <Lock {...props} />;
    case "log-out":
      return <LogOut {...props} />;
    case "moon":
      return <Moon {...props} />;
    case "panel-left-close":
      return <PanelLeftClose {...props} />;
    case "panel-left-open":
      return <PanelLeftOpen {...props} />;
    case "pencil":
      return <Pencil {...props} />;
    case "play":
      return <Play {...props} />;
    case "plug":
      return <Plug {...props} />;
    case "plus":
      return <Plus {...props} />;
    case "plus-circle":
      return <PlusCircle {...props} />;
    case "quote":
      return <Quote {...props} />;
    case "radar":
      return <Radar {...props} />;
    case "radio":
      return <Radio {...props} />;
    case "redo":
      return <Redo2 {...props} />;
    case "refresh":
      return <RefreshCw {...props} />;
    case "route":
      return <Route {...props} />;
    case "search":
      return <Search {...props} />;
    case "send":
      return <Send {...props} />;
    case "server":
      return <Server {...props} />;
    case "settings":
      return <Settings {...props} />;
    case "shield":
      return <Shield {...props} />;
    case "shield-alert":
      return <ShieldAlert {...props} />;
    case "shield-check":
      return <ShieldCheck {...props} />;
    case "shield-half":
      return <ShieldHalf {...props} />;
    case "shield-off":
      return <ShieldOff {...props} />;
    case "sliders-horizontal":
      return <SlidersHorizontal {...props} />;
    case "sun":
      return <Sun {...props} />;
    case "tag":
      return <Tag {...props} />;
    case "terminal":
      return <Terminal {...props} />;
    case "trash":
      return <Trash2 {...props} />;
    case "undo":
      return <Undo2 {...props} />;
    case "user":
      return <User {...props} />;
    case "users":
      return <Users {...props} />;
    case "x":
      return <X {...props} />;
    case "zoom-in":
      return <ZoomIn {...props} />;
    case "zoom-out":
      return <ZoomOut {...props} />;
    case "maximize":
      return <Maximize2 {...props} />;
  }
}

export function SelectableTile({
  label,
  checked,
  onChange,
  icon,
  className,
}: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  icon?: ReactNode;
  className?: string;
}) {
  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={checked}
      className={className ? `grdr-select-tile ${className}` : "grdr-select-tile"}
      data-checked={checked ? "true" : "false"}
      onClick={() => onChange(!checked)}
    >
      <span className="grdr-select-tile-left">
        {icon ? (
          <span className="grdr-select-tile-icon" aria-hidden="true">
            {icon}
          </span>
        ) : null}
        <span className="grdr-select-tile-label">{label}</span>
      </span>
      {checked ? (
        <span className="grdr-select-tile-check" aria-hidden="true">
          <Check size={15} strokeWidth={2.4} />
        </span>
      ) : null}
    </button>
  );
}

export function GrdrSelect({
  label,
  isLabelHidden = false,
  value,
  options,
  onChange,
  size = "md",
  variant = "input",
  width,
}: {
  label: string;
  isLabelHidden?: boolean;
  value: string;
  options: ReadonlyArray<{ value: string; label: string }>;
  onChange: (value: string) => void;
  size?: "sm" | "md" | "lg";
  variant?: "input" | "secondary" | "ghost";
  width?: number | string;
}) {
  return (
    <Selector
      label={label}
      isLabelHidden={isLabelHidden}
      options={options.map((o) => ({ value: o.value, label: o.label }))}
      value={value}
      onChange={onChange}
      size={size}
      variant={variant}
      width={width}
    />
  );
}

export function surfaceAction(label: string, icon?: GrdrIconName, children?: ReactNode) {
  return { label, icon, children };
}
