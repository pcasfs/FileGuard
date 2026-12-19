# 최종 제출 검증

제출 대상은 [pcasfs/FileGuard](https://github.com/pcasfs/FileGuard)이며 제출 공지의 기한은 2026년 12월 20일 23:59이다. [교수님 공식 템플릿 커밋](https://github.com/HimmelsscheibeVonNebra/2026_SystemProgramming/commit/fbe3d3f4c1150ab72c925ede676d496f1e388637) 시점의 Markdown과 XLSX 원본을 확인했다. 기존 v1 산출물을 바탕으로 요구사항·기능·함수·테스트 ID를 유지하면서 구현 상태를 반영했다. 공식 XLSX의 다섯 시트와 열 순서를 유지했다. DB 관련 자료와 SQL 질의 시트는 해당 사항이 없다. 제출된 이름이 `report.tex`인 입력 파일의 내용은 교수님의 제출 공지 본문이었으므로, 공지의 장 구성과 한글 XeLaTeX 요구를 바탕으로 보고서 서식을 구성했다.

## GitHub 업로드 대상 확인

2026-12-19에 GitHub 저장소 정보를 읽기 전용으로 확인했다. 대상은 공개 저장소 `pcasfs/FileGuard`이고 기본 브랜치 이름은 `main`이다. 첫 업로드 준비 시점의 조회에서 원격 브랜치가 없었다. 제출 자료의 원본, 발표자료 검토본과 실행 자료는 로컬에 보관한다.

## 보고서 재컴파일

Ubuntu에서 의존성을 준비한다.

```bash
sudo apt install texlive-xetex texlive-lang-korean texlive-latex-extra texlive-fonts-recommended fonts-noto-cjk
cd docs
xelatex -halt-on-error -interaction=nonstopmode FileGuard_report.tex
xelatex -halt-on-error -interaction=nonstopmode FileGuard_report.tex
```

목차와 표 번호를 갱신하기 위해 두 번 컴파일한다. 포함된 UML PDF를 사용한다. UML 소스 자체를 수정할 때는 `docs/images`에서 `xelatex use-case.tex`, `xelatex sequence.tex`를 실행하고 Markdown용 PNG를 Poppler의 `pdftoppm -r 150 -png -singlefile`로 다시 생성한다. 보고서 그림 참조는 `docs/` 기준 상대경로다.

## 저장소 구성 확인

| 제출 항목 | 증빙 |
|---|---|
| 프로젝트 소스 및 라이브러리 안내 | src/, include/, Makefile, README.md |
| 시나리오 및 UML | FileGuard_user-scenario.md, images/ |
| 명세 및 실제 시험 결과 | FileGuard_spec.xlsx, test-output.txt |
| 보고서 소스·PDF | FileGuard_report.tex, FileGuard_report.pdf |
| 발표자료 | slides/FileGuard_발표자료.pdf (식별 정보를 제거한 12쪽 PDF) |
| 실행·시연 | README.md, MANUAL_DEMO.md, scripts/ |
| 민감정보 및 생성 파일 제외 | 저장소 루트 .gitignore |

## 업로드 전후 체크리스트

- [x] [제공된 YouTube 시연 영상](https://www.youtube.com/shorts/-Eb_RxlV_Ho)의 공개 메타데이터 응답을 확인했다.
- [x] README.md와 보고서 부록에 영상 링크를 넣고 PDF를 재컴파일했다.
- [x] 발표자료의 식별 정보를 제거하고 PDF를 slides/에 추가했다.
- [ ] 작성자 이름과 전체 학번을 수업 제출 채널에 별도로 제공할지 확인한다.
- [x] GitHub main 브랜치 커밋 및 Push 승인을 받았다.
- [ ] 교수님을 GitHub 저장소 Collaborator로 초대하고 등록 상태를 확인한다. 계정 이메일은 교수님 제출 공지를 참고한다.
- [ ] GitHub 웹에서 README의 링크, XLSX 다운로드, PDF 렌더링, 원본·런타임·영상 파일 제외 여부를 확인한다.
