# 源码缺陷验证

## Python

以 VibeCheck 提交 `40a1270` 为基线，对五个公开仓库的六组成对文件运行源码分析。每组取修复提交和直接父提交中的同一个文件，以公开 diff 标注缺陷行。验证过程读取源码、解析语法树并编译补丁，仓库代码只作为数据使用。

| 案例 | 修复前核对的缺陷行 | 基线定位 | 当前定位 | 可验证补丁 | 修复提交 |
| --- | --- | ---: | ---: | ---: | --- |
| gprMax 电场内核的重复字典键 | 315 | 1/1 | 1/1 | 0 | [fb637de](https://github.com/gprMax/gprMax/commit/fb637deeeb48d0fc03c35fe65abddadd02589bd6) |
| HeartMirror 集成测试的三元素恒真断言 | 132 | 1/1 | 1/1 | 0 | [b53c908](https://github.com/hanjun88/heartmirror/commit/b53c908edbf6fa8d6d1f83de1fe1de01aff9ffd0) |
| SmoothCrawler-Cluster 验证模块的恒真断言 | 28、31、103、106、126、130、155、157、161、166、172、175、180、185、299、306、309、312、314 | 19/19 | 19/19 | 19 | [6306116](https://github.com/Chisanan232/SmoothCrawler-Cluster/commit/6306116a810c3abb3d35979abb02ac3211effbcf) |
| gotstate 协议测试的恒真断言 | 411 | 1/1 | 1/1 | 1 | [dc2f56e](https://github.com/Brad-Edwards/gotstate/commit/dc2f56eb0c246c5fd3daaf4b633f3d163f40bb81) |
| autocode 命令测试的同名方法覆盖 | 357 | 0/1 | 1/1 | 0 | [5a06ebe](https://github.com/charlieanna/autocode/commit/5a06ebed2a9c2b901ae1bef5565f5ebe1f4051b8) |
| autocode 任务测试的同名方法覆盖 | 705 | 0/1 | 1/1 | 0 | [5a06ebe](https://github.com/charlieanna/autocode/commit/5a06ebed2a9c2b901ae1bef5565f5ebe1f4051b8) |

定位从 22/24 增至 24/24。修复后的六个文件均未触发源码缺陷规则。可验证补丁从 1 处增至 20 处，生成的断言条件与提示表达式均和对应的公开修复一致。三元素断言与被覆盖的类方法由报告定位，修复意图由维护者确认。

本表衡量已标注语法树规则的定位与补丁。规则覆盖率和全项目业务正确性需要单独评估。长函数属于维护性检查，未计入本表。

离线回归覆盖多行断言、非 ASCII 字符、CRLF 和注释保留，也覆盖属性 getter/setter、重载、条件定义和显式保留旧方法等对照情况。在 `backend` 目录运行 `python -m pytest tests/unit/test_source_quality.py`。

## JavaScript 和 TypeScript 重复对象属性

对三个公开仓库的五组文件，逐一比较修复 PR 第一个提交的父提交和最后一个提交。以公开补丁删除或改写的属性行为标注，检查报告中的两次定义位置。基线为 VibeCheck 提交 `f298bfd`，仓库源码只交给静态解析器。

| 项目和文件 | 标注缺陷 | 基线定位 | 当前定位 | 修复后的报告条目 | 公开修复 |
| --- | ---: | ---: | ---: | ---: | --- |
| uiu-student-brain `PostForm.jsx` | 3 | 0 | 3 | 0 | [PR #2](https://github.com/souravsahapartho/uiu-student-brain/pull/2) |
| uiu-student-brain `CalendarView.jsx` | 12 | 0 | 12 | 0 | [PR #2](https://github.com/souravsahapartho/uiu-student-brain/pull/2) |
| atlas-worker `src/index.ts` | 4 | 0 | 4 | 0 | [PR #29](https://github.com/hosamhosaam5-ops/atlas-worker/pull/29) |
| atlas-worker `src/orders/intake.js` | 1 | 0 | 1 | 0 | [PR #29](https://github.com/hosamhosaam5-ops/atlas-worker/pull/29) |
| herdr-web `BackendSettingsDialog.test.tsx` | 2 | 0 | 2 | 0 | [PR #39](https://github.com/trillium/herdr-web/pull/39) |

共定位 22 处标注缺陷，修复后五个文件的同类条目均为零。公开样本中的冲突由维护者确定如何修改。单独的回归样例验证了相邻、键和值完全相同的字面量可生成补丁。该补丁保留对象的属性顺序和描述符。访问器配对、解构和未知计算属性的对照样例也通过了检查。
