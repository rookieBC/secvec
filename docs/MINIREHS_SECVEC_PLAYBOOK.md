# `yaklang/minirehs` 独立拆仓 + Ragel 风格 Go 组合子编译 + `secvec` 换核与超长分段操作手册

> **文档定位**：本手册为主会话直接执行的工程级操作蓝图（Execution Playbook）。主会话读取本手册后，按 Phase 1 -> Phase 4 顺序逐步落地、验证并提交。

---

## 0. 核心架构铁律与前置状态核查

### 0.1 四条硬性架构铁律

1. **开启 `CGO_ENABLED=1` 并保留 `go-pcre2-lite`**：
   - 正式解除早期 `CGO_ENABLED=0` 约束。`github.com/yaklang/minirehs` 与 `github.com/yaklang/secvec` 统一运行在 `CGO_ENABLED=1` 下。
   - 完整保留 `github.com/VillanCh/go-pcre2-lite v0.1.6`、`native/` 下的 Teddy SIMD（SSSE3 / ARM NEON + 标量孪生）字面量预过滤器，以及纯 C99 Glushkov 位并行 `BackendMVS` 内核。
2. **`github.com/yaklang/minirehs` 直接从 `yaklang/common/minirehs` 迁出并保持 100% 导出兼容**：
   - 源码基线直接取自 `/Users/v1ll4n/Projects/yaklang/common/minirehs`。
   - 现有全部导出符号（`PatternID`、`Flag`、`Pattern`、`Match`、`BackendKind`、`Database`、`Scratch`、`Compile`、`SaveImage`、`LoadImage`、`BuildGroup`、`Group` 等）签名与行为 **100% 零破坏兼容**，确保后续 `yaklang` 主仓可直接删除内置 `common/minirehs` 并平滑迁移至 `github.com/yaklang/minirehs`。
3. **Ragel 风格 = 纯 Go 原生结构体与组合子 API（禁绝自定义文本语法 DSL）**：
   - 不设计任何外部文本 DSL 或自定义语法文件解析器。
   - 直接在 Go 代码中通过结构体与 Builder 函数表达原子算子（`Op`）、多算子复合规则链（$R_1 \dots R_M$）、共同第一入口前缀共享、算子间字节跨度约束（`Gap`）与上下文围栏状态切换（`Gate`），**编译目标直接落到 `minirehs.Database` + 扁平状态转移表**。
4. **消灭 `1024B` 截断盲区与手写 `countSubstrings` 累加**：
   - 废除 `secvec/canonical.go` 仅截取 `768B head + 256B tail` 的中段盲区及 `payload_embed.go` 散落的手写子串遍历。
   - 升级为 **零拷贝语法感知超长分段器 + `minirehs` 单趟编译扫描**，同时输出段落级异常定位与四大易混体裁（真实攻击载荷 / `.min.js` 压缩混淆代码 / 工程源代码文件 / 带代码块的技术安全文章）的判别特征及 `SensitivityProfile` 敏感度档位。

### 0.2 执行前工作区状态检查（必读）

在动手修改 `/Users/v1ll4n/Projects/secvec` 前，先执行 `git -C /Users/v1ll4n/Projects/secvec status` 与 `git diff` 检查现有未提交改动：
- 当前工作区中 `taxonomy.go` 与 `dims.go` 等文件已包含 pre-GA 新增槽位与分类锚点（如 `ClassBenignCodeJS`、`ClassBenignMarkupDoc`、`Dim2xSuppressMinifiedJS`、`Dim2xSuppressSourceCode`、`Dim2xSuppressArticleHTML`、`Dim4xSessQPSLog`..`Dim4xAttackerScore` `[176..183]` 等）。
- **执行原则**：保留并复用这套已升级的 256 维 `Dim*` 槽位定义与 `Class*` 分类体系，在此基础上将特征提取内核切换为 `github.com/yaklang/minirehs` 编译式引擎与超长分段架构，切勿误用 `git checkout` 回退已有维度定义。

---

## Phase 1：拆仓构建 `github.com/yaklang/minirehs`

### Step 1.1 创建本地目录与 GitHub 远端仓库

1. 本地路径约定：`/Users/v1ll4n/Projects/minirehs`
2. 初始化模块与远端仓库：
   ```bash
   mkdir -p /Users/v1ll4n/Projects/minirehs
   cd /Users/v1ll4n/Projects/minirehs
   git init -b main
   go mod init github.com/yaklang/minirehs
   gh repo create yaklang/minirehs --public --description "High-performance multi-regex & Go-native Ragel-style operator chain engine (SIMD Teddy + C99 MVS + PCRE2)" --source=.
   ```

### Step 1.2 全量迁出 `/Users/v1ll4n/Projects/yaklang/common/minirehs`

1. 将 `/Users/v1ll4n/Projects/yaklang/common/minirehs/` 下的全部生产源码、C99/SIMD `native/` 目录、`tools/`、`examples/`、测试文件及架构文档（`README.md`、`MINI_VECTOR_SCAN_IMPL.md`、`COMPILE_IMAGES.md`、`RUNTIME_PERFORMANCE.md` 等）完整拷贝至 `/Users/v1ll4n/Projects/minirehs/`。
2. 批量替换模块内自引用路径：
   - `"github.com/yaklang/yaklang/common/minirehs"` -> `"github.com/yaklang/minirehs"`
   - `"github.com/yaklang/yaklang/common/minirehs/tools/amalgamate"` -> `"github.com/yaklang/minirehs/tools/amalgamate"`
3. 检查 `testdata/gen_corpus.go`：确保其顶部带有 `//go:build ignore`（若原本已有则保留），防止离线语料生成脚本把 `github.com/mattn/go-sqlite3` 带入主库 `go.mod`。

### Step 1.3 剥离仅有的 3 处 `yaklang` 内部依赖（逐文件精确手术）

拆仓后生产代码不得包含任何 `github.com/yaklang/yaklang/...` import。按以下清单逐一替换：

| 序号 | 原依赖路径 | 涉及文件 | 精确解耦实现方案 |
| :--- | :--- | :--- | :--- |
| 1 | `github.com/yaklang/yaklang/common/utils/regexp-utils` | `database.go`、`verifier.go` 及 5 个测试文件（`consistency_test.go`、`literal_routeb_test.go`、`pcre2_syntax_test.go`、`program_differential_test.go`、`system_validation_test.go`） | 在包内新增 `regexputil.go`，直接基于标准库 `regexp`（优先）+ `github.com/VillanCh/go-pcre2-lite/regexp2`（回退，处理 lookaround/backref）实现内置双模包装器 `dualRegexp`，提供 `CanUse() bool`、`Match([]byte) (bool, error)`、`MatchString(string) (bool, error)`、`FindAllMatchIndex(string) ([][]int, error)`。彻底切断对 `yaklang/common/utils` 和 `samber/lo` 的间接依赖。 |
| 2 | `github.com/yaklang/yaklang/common/log` | `options.go` (`L3`, `L13-18`) | 保留导出的 `Logger` 接口与 `WithLogger(l Logger)` 选项；将 `defaultLogger` 的 `Infof` / `Warnf` / `Errorf` / `Debugf` 全部改为空操作（No-op），与 `yaklang/common/suricata/engine/prefilter.go` 中的 `silentMinirehsLogger` 实践保持一致。 |
| 3 | `github.com/yaklang/yaklang/common/utils` | `rehs_api.go` (`L152`, `L294`, `L337`, `L368`, `L430`, `L459`) | 在 `rehs_api.go` 内联两个无外部依赖的辅助函数：`interfaceToStringSlice(v any) []string`（支持 `string`、`[]string`、`[][]byte`、`[]any`）与 `interfaceToBytes(v any) []byte`（支持 `[]byte`、`string`、`fmt.Stringer`），保证 `BuildGroup(patterns any, ...)` 与 `Group` 全套方法签名完全不变。 |

> **测试文件小依赖清理**：`scratch_allow_test.go` 中若使用了 `github.com/stretchr/testify/require`，可替换为几行标准库 `t.Fatalf` 辅助断言，使 `go.mod` 保持极度干净，仅依赖 `github.com/VillanCh/go-pcre2-lite v0.1.6` 与 `github.com/klauspost/compress`。

### Step 1.4 阶段一验证门禁

在 `/Users/v1ll4n/Projects/minirehs` 下执行：

```bash
go mod tidy
rg 'github\.com/yaklang/yaklang' .   # 必须 0 命中
CGO_ENABLED=1 go test -race ./...    # 原有全部单测、差分测试、MVS/Teddy/Image 测试 100% 通过
```

---

## Phase 2：在 `github.com/yaklang/minirehs` 中构建 Go 原生 Ragel 风格组合子编译器

在 `/Users/v1ll4n/Projects/minirehs/ragel/` 下新增子包 `package ragel`（import 路径 `github.com/yaklang/minirehs/ragel`）。选择独立子包既能保证顶层 `minirehs` 导出命名空间与 `yaklang/common/minirehs` 100% 一致，又能直接编译到底层 `minirehs.Database`。

### Step 2.1 Go 原生组合子 API 设计（零文本 DSL，纯 Go 结构体编码）

提供以下核心导出类型与构造器：

```go
package ragel

import "github.com/yaklang/minirehs"

type (
    ChainID     uint16
    CategoryID  uint8       // 一级算子语法类别 [0..MaxCategories-1]，用于二级转移频度统计
    ContextFlag uint16      // 状态机内联上下文位掩码（如代码块围栏、HTML code/pre、多行注释）
)

const (
    MaxCategories            = 16
    CtxMarkdownFence ContextFlag = 1 << 0 // ``` 或 ~~~ 代码围栏
    CtxHTMLCodeBlock ContextFlag = 1 << 1 // <code>...</code> 或 <pre>...</pre>
    CtxBlockComment  ContextFlag = 1 << 2 // /* ... */
)

// Expr 是所有原子算子与复合状态图节点的统一 Go 接口（纯编译期 AST 节点）。
type Expr interface {
    isRagelExpr()
}

type Builder struct { /* 驻留算子池、规则链定义、门控定义 */ }

func NewBuilder() *Builder

// 1. 原子算子构造器（内部按 (canonicalExpr, flags) 自动 Hash-Consing 去重合并！）
func (b *Builder) Lit(s string) Expr
func (b *Builder) LitI(s string) Expr
func (b *Builder) AnyLit(lits ...string) Expr
func (b *Builder) AnyLitI(lits ...string) Expr
func (b *Builder) Re(expr string, flags minirehs.Flag) Expr

// 为算子绑定一级语法族（命中该算子时参与 Bigram[prevCat][currCat] 二级转移计数）
func (b *Builder) Cat(cat CategoryID, e Expr) Expr

// 2. Ragel 风格组合子（直接写在 Go 代码中）
func Seq(items ...Expr) Expr              // 顺序串联：r1 -> r2 -> ... -> rN
func Alt(branches ...Expr) Expr           // 并联分支：r1 | r2 | ...（编译期自动提取共同入口）
func Opt(e Expr) Expr                     // 可选节点：e?
func Gap(maxBytes int) Expr               // 相邻检查点之间的最大字节跨度约束（默认如 64B）
func Step(e Expr) Expr                    // 显式推进深度检查点：命中即推进该链 Depth 阶梯

// 3. Ragel 状态图门控动作（与业务算子编译进同一个 minirehs.Database，单趟扫描内联切换状态！）
func (b *Builder) GateToggle(flag ContextFlag, e Expr)
func (b *Builder) GateEnter(flag ContextFlag, e Expr)
func (b *Builder) GateExit(flag ContextFlag, e Expr)

// 4. 注册一条命名规则链 R_m
func (b *Builder) Chain(name string, group CategoryID, steps ...Expr) ChainID
```

### Step 2.2 三阶段编译算法（`Builder.Compile` -> `minirehs.Database` + 扁平转移表）

`func (b *Builder) Compile(opts ...minirehs.Option) (*Program, error)` 必须完成以下三步编译：

1. **Pass 1 —— 跨规则算子去重合并（Operator Interning）**：
   - 将 `Lit` / `AnyLit` 规范化为转义后的最小非捕获正则（对共享前缀的字面量集合做前缀提取，如 `(?:union|update)`，便于 `minirehs` 提取必需字面量喂给 Teddy SIMD）。
   - 维护 `internMap[patternKey]minirehs.PatternID`：若规则 #N、#M、#X 都引用了同一算子（如引号、SQL 注释、`select`、函数括号），它们在底层 `minirehs.Database` 中**只编译一次，共享唯一 `PatternID`**。
2. **Pass 2 —— 局部无检查点子图正则融合（Sub-graph Regex Fusion）**：
   - 若 `Seq` / `Alt` / `Opt` 子树内部**不含独立的 `Step` 深度采样点**且 `Gap` 小于局部上限（如 `<= 48` 字节，且 Flags 一致、不含冲突 PCRE2 构造），编译器自动将其内联融合为单条正则（如 `(?:union(?:/\*[\s\S]{0,32}?\*/|\s){1,16}select)`）下推给 `minirehs.Compile`。
   - 这样可直接利用 `minirehs` 的 Teddy SIMD + Rose-lite 双向锚定窗口（`mvs_bicover.go`）在底层 C99/DFA 内一次完成局部序列确认。
3. **Pass 3 —— 共享第一入口的前缀状态自动机（Shared-Entry Progression Automaton）**：
   - 将每条规则链 $R_m$ 展开为检查点序列 $S_{m,0}, S_{m,1}, \dots, S_{m,L_m-1}$（每步对应一组可触发的 `PatternID` 及与上一步的最大允许间隔 `maxGap`、最小偏移约束）。
   - 构建**零指针扁平 CSR 索引表**（编译后只读、多协程安全共享）：
     - `patternMeta[PatternID]`：记录该算子的 `CategoryID`、门控动作 `(gateOp, ContextFlag)`、以及它在 `entryTable` 和 `advanceTable` 中的起止切片偏移；
     - `entryTable`（**共同第一入口索引**）：当 `PatternID` 命中时，$O(1)$ 定位所有以该算子作为第一入口（$S_{m,0}$）的规则链，直接激活对应链状态 `step = 1`；
     - `advanceTable`：对仅处于活跃状态的规则链实例，检查 `match.From - prevTo <= maxGap`（允许 `-2 <= match.From - prevTo` 容忍轻微边界重叠），满足则推进到下一步 `step + 1`，实时更新该链本次扫描达到的最大步数 `maxStepReached[m]`；到达终点 $L_m$ 时递增 `fullHits[m]`（并根据命中时刻的 `ctxMask` 分别计入 `FencedHits[m]` 或 `UnfencedHits[m]`）。
   - 底层调用 `minirehs.Compile(patterns, ...)` 时强制确保定位模式开启（默认 `minirehs.WithReportLocation(true)`，后端默认 `Auto` 或按选项指定支持精确 `[From, To)` 的后端）。

### Step 2.3 单趟扫描执行与有序性保障（关键细节！）

```go
type Program struct {
    db         minirehs.Database
    numChains  int
    chainNames []string
    totalSteps []uint8
    // 只读扁平 CSR 转移表 ...
}

type Scratch struct {
    rehsScratch *minirehs.Scratch
    hitBuf      []minirehs.Match
    // 复用的零分配状态数组（按 numChains 预分配）:
    ChainDepth       []float32 // [0..numChains-1] 归一化推进深度 maxStep / totalSteps ∈ [0, 1]
    ChainHits        []uint16  // 完整走完链全程的命中次数
    UnfencedDepth    []float32 // 仅在非代码围栏（裸文本/裸参数）中达到的最大推进深度！
    UnfencedHits     []uint16  // 非围栏完整命中次数
    FencedHits       []uint16  // 落在 ``` / <code> 围栏内的命中次数
    CatHits          [MaxCategories]uint16
    Bigram           [MaxCategories][MaxCategories]uint16 // 二级算子转移频度矩阵
    TotalFenceToggles uint16
}
```

> **工程红线（Match 流有序性）**：
> `minirehs.Database.Scan` 在多桶 Teddy 或主引擎 + fallback 复合模式下，回调产出的 `Match{ID, From, To}` **不一定天然按 `From` 全局单调递增**。
> 因此 `Program.ScanWithContext(data []byte, initCtx ContextFlag, sc *Scratch) (endCtx ContextFlag, err error)` 内部必须：
> 1. 先将回调命中收集进预分配的 `sc.hitBuf[:0]`（对 `From < 0` 的纯存在性 PCRE2 兜底命中单独标记处理）；
> 2. 若检测到 `hitBuf` 存在逆序（单趟检查仅需一次比较），立即原地按 `(From asc, To asc, ID asc)` 排序（小切片插入排序，零堆分配）；
> 3. 在严格按字节偏移递增的 `hitBuf` 上单趟线性推进：`切换 Gate 上下文位 -> 累加 CatHits 与 Bigram[prevCat][cat] -> 推进 advanceTable 与 entryTable`。
> 4. 支持跨分段传入 `initCtx` 并返回 `endCtx`（使超长 Markdown 文章跨段落的 ```` ``` ```` 围栏开闭状态无缝衔接！）。

### Step 2.4 单元测试与推送 `github.com/yaklang/minirehs`

为 `minirehs/ragel` 编写完备单测（`ragel_test.go`）：
1. 验证跨 10 条规则链共享相同子串/正则时，`prog.NumPatterns()` 严格等于去重后的唯一算子数；
2. 验证 4 步规则链仅命中前 3 步时，`ChainDepth` 精确等于 `0.75`，命中全部 4 步时为 `1.0` 且 `ChainHits == 1`；
3. 验证 `Gap(32)` 在间隔 `<= 32B` 时放行推进、间隔 `> 32B` 时阻断推进；
4. 验证 Markdown ```` ``` ```` 围栏内外的相同规则链分别准确计入 `FencedHits` 与 `UnfencedHits`/`UnfencedDepth`；
5. 验证二级转移矩阵 `Bigram[catA][catB]` 计数精确且 `Program.Scan` 在 `testing.AllocsPerRun` 下达到 **0 allocs/op**（复用 `Scratch`）。

测试全绿后提交并推送到 `github.com/yaklang/minirehs`，打上初始版本标签 `v0.1.0`：
```bash
cd /Users/v1ll4n/Projects/minirehs
CGO_ENABLED=1 go test -v ./...
git add -A && git commit -m "feat: standalone minirehs from yaklang + Go-native Ragel operator chain compiler"
git push -u origin main
git tag v0.1.0 && git push origin v0.1.0
```

---

## Phase 3：`secvec` 换核接入 `minirehs/ragel` + 超长分段与体裁判别架构

### Step 3.1 升级 `/Users/v1ll4n/Projects/secvec/go.mod`

1. 在 `/Users/v1ll4n/Projects/secvec` 中引入 `github.com/yaklang/minirehs v0.1.0`（本地联调迭代阶段可临时辅以 `replace`，最终提交前确保远端 tag 可拉取并移除本地绝对路径 `replace`）。
2. 更新 `doc.go` 与 `README.md` 中的构建说明：明确标注 v2+ 编译需要 `CGO_ENABLED=1`（底层由 `yaklang/minirehs` 提供 SIMD + C99 MVS + PCRE2 编译加速）。

### Step 3.2 用 `minirehs/ragel` 重构 `secvec` 载荷编译扫描器（新建 `compiled_rules.go`）

彻底移除 `payload_embed.go` 中不断膨胀的手写 `countSubstrings` 循环，改为进程初始化（`sync.Once`）预编译一个全局只读 `*ragel.Program` + `sync.Pool` 管理的 `*ragel.Scratch`（保证无锁并发安全且零分配复用）：

1. **定义 12 个一级算子类别（`CategoryID`）用于二级频度谱 `Bigram[12][12]`**：
   - `CatQuoteDelim`（引号/反引号定界）
   - `CatLogicComp`（布尔逻辑/比较算子 `and/or/xor/=/!=/like`）
   - `CatSQLVerb`（SQL DML/DDL/联合查询核心词）
   - `CatSQLFuncSys`（SQL 延时/报错/系统元数据函数）
   - `CatMarkupTag`（HTML/XML/SVG/Script 标签结构）
   - `CatEventProto`（DOM 事件属性 `on*=` 与伪协议 `javascript:/vbscript:/data:`）
   - `CatShellMetaBin`（Shell 管道/命令替换与 OS 敏感二进制/路径）
   - `CatTemplateJNDI`（模板表达式定界与 JNDI/EL 反射链）
   - `CatDeserGadget`（Java/Fastjson/PHP/Pickle 反序列化魔数与类链）
   - `CatJSCodeStruct`（JS/源码语法骨架 `function/=>/var/let/const/return/import/class`）
   - `CatDocProseStruct`（Markdown/HTML 排版块标签 `<p>/<div>/<h1..6>/<ul>` 与散文标点）
   - `CatEncodeComment`（内联注释 `/**/`、`--`、编码转义簇）
2. **编写 40+ 条共享入口的 Go 原生 Ragel 规则链**：
   - 每类攻击原语（`DimPrimSQLDML`..`DimPrimPromptInj` `[24..39]` 及 `Dim2xSubSQLiUnionStack`..`Dim2xFormatProtoAnomaly` `[64..75]`）不再靠粗糙子串计数，而是由对应规则链的 **`ChainDepth[m]`（部分推进深度）+ `ChainHits[m]`（完整命中密度）+ `Bigram` 二阶耦合项** 联合驱动！
   - 良性体裁抑制器（`Dim2xSuppressProse`..`Dim2xSuppressCleanStruct` `[76..81]`）同样由编译进同一 `minirehs.Database` 的代码链、压缩 JS 链、文档标签链与围栏门控比率同步算出，真正实现**一次字节扫描算出全维度深度矩阵**。
3. **双视图扫描（Raw + Canonical Decoded）**：
   - 对当前分段若检测到存在编码特征（`%XX`、`\u00XX`、`&#xXX;`、Base64 内嵌载荷），对解码后的 `normBuf` 复用同一个 `ragel.Scratch` 再跑一次极速 `prog.Scan`，取 `max(rawDepth, decodedDepth)`，既防多层编码绕过，又对无编码纯文本（如普通 `.min.js` 和长文章）保持**严格单次扫描**！

### Step 3.3 零拷贝语法感知超长分段器（新建 `segmenter.go` + `document.go`）

彻底解决旧版 `maxScanWindow = 1024` 丢弃长文中段、以及无法区分“超长技术文章 / `.min.js` / 源码文件 / 夹带攻击”的核心痛点：

1. **不断词、不破引号的语法感知切分器 `SplitSegments(raw []byte, maxSegBytes int) []SegmentSpan`**：
   - 当 `len(raw) <= 1536` 时：直接作为单个 `SegmentSpan{0, len(raw)}` 处理，零切分开销。
   - 当 `len(raw) > 1536` 时（推荐目标段长 `target = 2048B`，硬上限 `hardMax = 4096B`）：
     - **优先级 1（Markdown/HTML 围栏与自然段边界）**：跟踪 ```` ``` ```` / `~~~` / `<pre`..`</pre>` 边界与双换行 `\n\n`，让每个代码块示例与自然散文段各自独立成段，并通过 `Program.ScanWithContext` 跨段传递 `ContextFlag`。
     - **优先级 2（单行超长 `.min.js` / 大 JSON 括号与引号安全切分）**：扫描时维护 `inSingleQuote / inDoubleQuote / inTemplateLit / escaped` 与 `braceDepth / bracketDepth / parenDepth`。当段长达到 `target` 后，在**引号之外**遇到语句或对象分隔点（优先顶层或低深度 `;`、`},`、`};`、`]\n`、`\n`）处切刀，**绝不把任何标识符、字符串常量或攻击关键字从中间劈断**。
2. **新增敏感度档位与段落级异常定位导出 API**：

   ```go
   type SensitivityProfile uint8

   const (
       SensitivityBalanced       SensitivityProfile = iota // 默认：WAF/NDR 通用，抑制纯 .min.js / 源码 / 文章围栏示例，检出非围栏夹带攻击
       SensitivityStrict                                   // 高敏档：纯标量/表单接口使用，围栏内高深度攻击链同样触发告警
       SensitivityCodeAndDocSafe                           // 文档/代码安全档：富文本编辑器、代码仓库、AI 知识库场景专用
   )

   type SegmentFinding struct {
       Index          int     `json:"index"`
       ByteStart      int     `json:"byte_start"`
       ByteEnd        int     `json:"byte_end"`
       InCodeFence    bool    `json:"in_code_fence"`
       AttackScore    float32 `json:"attack_score"`
       MaxChainDepth  float32 `json:"max_chain_depth"`
       DominantChain  string  `json:"dominant_chain"`
       Vec            PVec2x  `json:"-"`
   }

   type DocumentReport struct {
       AggregatedVec       PVec2x           `json:"aggregated_vec"`
       DominantGenre       string           `json:"dominant_genre"` // "attack" | "minified_js" | "source_code" | "tech_article" | "structured" | "prose"
       SegmentCount        int              `json:"segment_count"`
       MinifiedJSCoherence float32          `json:"minified_js_coherence"`
       SourceCodeCoherence float32          `json:"source_code_coherence"`
       FencedAttackRatio   float32          `json:"fenced_attack_ratio"`
       OutlierContrast     float32          `json:"outlier_contrast"`
       Findings            []SegmentFinding `json:"findings,omitempty"`
   }

   func AnalyzeDocument(raw []byte, profile SensitivityProfile) DocumentReport
   func EmbedPayloadWithProfile(raw []byte, profile SensitivityProfile) PVec2x
   ```

3. **四大易混体裁的跨段聚合数学逻辑（确保 `EmbedPayload` / `EmbedPayload2x` 严格前缀恒等）**：
   - **`.min.js` 压缩混淆代码 vs 恶意混淆攻击（JSFuck / Packer / 注入）**：
     - 真实 `.min.js`（Webpack/Vite/Rollup/Monaco/Forge）：几乎每个 Segment 都呈现高且平稳的 `CatJSCodeStruct` 链命中（段间变异系数 CV 极低）、高括号配平度、极低 `UnfencedAttackChainDepth`（偶发 `select`/`delete`/`script` 字符串皆处于闭合引号或属性访问 `.select()` 上下文中）-> 强激活 `Dim2xSuppressMinifiedJS`。
     - 恶意 JS 混淆载荷（`eval(function(p,a,c,k,e,d)...)`、JSFuck `(![]+[])`、DOM 窃密 `document.cookie` 外带）：触发 `Dim2xEvasionPackerObfusc` 与 `Dim2xSubXSSDOMSink` 复合链，显式阻断 `Dim2xSuppressMinifiedJS`。
   - **工程源代码文件 vs WebShell / 代码注入**：
     - 工程源码具有跨段一致的模块声明链（`package/import/#include/func/class/interface`）与缩进/花括号树平衡 -> 激活 `Dim2xSuppressSourceCode`；而 WebShell 具有超短高熵执行汇（`eval($_POST[...])`、`Runtime.getRuntime().exec`、`cmd /c`）无完整工程模块上下文。
   - **超长技术安全文章 vs 长文夹带攻击**：
     - 若文章共 $K$ 段，攻击链命中高度集中在 `InCodeFence == true` 的代码示例段（`FencedAttackRatio >= 0.80`），且所有 `InCodeFence == false` 的正文段均呈现高散文熵与低 `UnfencedDepth` -> 在 `SensitivityBalanced` / `SensitivityCodeAndDocSafe` 下以正文特征 + `Dim2xSuppressArticleHTML` 为主，不误报；
     - **夹带检出**：一旦任意一个**非围栏段**（或 JSON/表单中的异常段）出现高 `UnfencedDepth` 离群峰值（`OutlierContrast = maxUnfencedScore - medianSegScore` 显著升高），聚合器直接采用该最高危异常段的 L7 核心特征生成 `PVec(64)` 与 `PVec2x(128)`（严格保持 `p2x.ToPVec() == pvec` 比特级恒等！），并在 `DocumentReport.Findings` 中精确返回该异常段的 `[ByteStart, ByteEnd)`！

---

## Phase 4：万级正负样本集扩容（WAF + NDR 实时攻击者定位）与重训评测

### Step 4.1 扩建大规模正负样本集（训练集 + 独立盲测集 >= 10,000 条）

编写或扩展数据构建脚本（可放在 `cmd/secvec-gen` 或 `examples/datasets/` 生成工具中，注意**按源文件哈希严格划分 Train 与 Holdout，严禁同一 `.min.js` 或同一篇文章的不同切片同时出现在训练集和测试集中**）：

1. **高难度负样本重度扩容（至少 5,000+ 条）**：
   - **真实 `.min.js` 与前端打包产物（1,500+ 条，长度覆盖 `256B ~ 64KB`）**：
     从本地仓库 `/Users/v1ll4n/Projects/{monaco-editor-demo,yakit,legion-fe,LibreChat,ragflow}` 提取真实生产 `.min.js` / worker bundle / source-map 剥离产物（包含内含 SQL 关键字、HTML 模板字符串、正则字面量的前端框架代码）。
   - **多语言工程源代码与配置文件（1,200+ 条）**：
     抽取 Go、TypeScript/JS、Python、Java、C99、SQL DDL 建表迁移脚本、YAML/Dockerfile、`git diff` 补丁。
   - **超长安全技术文章与富文本 HTML（1,000+ 条）**：
     从 `/Users/v1ll4n/Projects/{www.yaklang.com,articals}` 提取真实安全研究 Markdown 文章与编译后 HTML（天然包含大量代码块里的漏洞复现命令与 SQL/XSS 示例！）。
   - **常规与复杂业务 API 流量（1,500+ 条）**：
     GraphQL 复杂嵌套查询、OpenAPI 大型 JSON 请求体、JWT/OAuth 令牌、多语种中英文长评论、带特殊标点的业务搜索词。
2. **正样本与“长文夹带攻击”对抗样本扩容（至少 5,000+ 条）**：
   - 汇聚 `yaklang/hack-skills`、`PayloadsAllTheThings`、`SecLists`、`OWASP CRS` 回归集、本地 `nuclei-templates/http/cves` 真实漏洞利用载荷；
   - **专门构造 500+ 条“长文/大 JSON 夹带攻击”样本**：将真实 SQLi / XSS / JNDI / CMDi / SSTI 载荷随机埋入 `8KB ~ 48KB` 的正常技术文章非围栏段落或大型业务 JSON 深层字段中，检验分段扫描器的中段检出率！
   - **WAF HTTP 上下文 + NDR 会话级攻击者画像样本**：覆盖高频扫描器（高 `Dim4xSessQPSLog`、`Dim4xSessParamFuzzRate`、`Dim4xSessErrorStorm`）、伪造浏览器 UA 但 TLS 指纹失配（`Dim4xSessUAJAMismatch`）、AI Agent 读响应线索跳跃探测、加密 WebShell 交互与慢速/分片绕过流量。

### Step 4.2 重新训练 `assets/*.svmodel` 并同步文档与示例

1. 运行 `CGO_ENABLED=1 go run ./cmd/secvec-gen` 重新训练并导出 `assets/{payload,request,response,traffic,wire}.svmodel`（保持 `.svmodel` v2 格式与 v1 读取兼容）。
2. 更新 [docs/DIMENSIONS.md](file:///Users/v1ll4n/Projects/secvec/docs/DIMENSIONS.md)：
   - 完整记录 256 维中每一维的可解释性分类（白盒 / 灰盒二级算子转移谱 / 黑盒正交 Sketch）；
   - 详细补充 `minirehs/ragel` 规则链深度 `ChainDepth`、二级算子转移频度 `Bigram` 以及超长分段体裁聚合公式的数学定义。
3. 在 `examples/` 中新增或升级一个端到端演示（例如 `examples/05_long_doc_and_waf_ndr`）：直观展示同一套模型同时处理 **30KB `.min.js`（零误报放行）**、**20KB 带漏洞代码示例的安全博客（`Balanced` 零误报放行）**、**20KB 长文第 12 段夹带真实注入（精准定位字节偏移并拦截）** 以及 **NDR 高频攻击源识别**。

---

## 5. 最终交付验收红线（Definition of Done）

主会话完成全部操作后，必须逐项核对以下指标全部达标再算收官：

- [x] **仓库 1 (`github.com/yaklang/minirehs`)**：
  - 无任何 `github.com/yaklang/yaklang/...` 耦合，`BuildGroup` / `Compile` / `Database` / `SaveImage` 100% 兼容原 `yaklang/common/minirehs`；
  - `minirehs/ragel` Go 原生组合子支持算子去重、子图融合、共同入口推进深度 `ChainDepth`、围栏门控 `ContextFlag` 与二级频度 `Bigram`，复核 `Scratch` 扫描零堆分配；
  - `CGO_ENABLED=1 go test ./...` 全绿，已推送到 `https://github.com/yaklang/minirehs` 并打上版本 tag。
- [x] **仓库 2 (`github.com/yaklang/secvec`)**：
  - `go.mod` 正式依赖远端发布的 `github.com/yaklang/minirehs`，彻底移除旧版截断盲区与手写 `countSubstrings` 堆积；
  - 套娃向量严格前缀恒等：`p4x.To2x() == p2x` 且 `p2x.ToPVec() == pvec` 100% 比特级成立；
  - **抗误报指标（Unseen Holdout，`SensitivityBalanced`）**：真实 `.min.js`、多语言源码文件、含代码块的安全技术文章误报率（FPR） **`< 0.5%`**；
  - **长文夹带检出率**：埋在 `5KB ~ 48KB` 中后段的非围栏攻击载荷召回率 **`>= 97%`**，且 `AnalyzeDocument` 准确定位异常段落起止偏移；
  - **整体分类与盲测精度**：主测试集 Macro-F1 **`>= 0.98`**，野生 GitHub 盲测集威胁召回率 **`>= 90%`**；
  - **实时吞吐延迟**：单协程短载荷（`<= 512B`）向量化+推理平均耗时 **`< 15µs`**，`32KB` 长文档分段全扫耗时 **`< 400µs`**；
  - `CGO_ENABLED=1 go test ./...` 与 `examples/01..05` 全部实跑通过，代码与重训后的 `.svmodel` 已推送到 `https://github.com/yaklang/secvec`。
