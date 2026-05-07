#include "statswindow.h"
#include <QVBoxLayout>
#include <QDateTime>
#include <QCloseEvent>
#include <QToolTip>
#include <QtCharts>

using namespace Qt::Literals::StringLiterals;

StatsWindow::StatsWindow(QWidget *parent)
    : QWidget(parent)
{
    setupUI();
    timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, &StatsWindow::onSample);
    timer->start(1000);   // 每 2 秒采样一次
}

StatsWindow::~StatsWindow()
{
}

/* -----------------------------------------------------------
   关闭窗口时只隐藏，不销毁，以保持数据不丢失
   ----------------------------------------------------------- */
void StatsWindow::closeEvent(QCloseEvent *event)
{
    event->ignore();
    this->hide();
}

/* -----------------------------------------------------------
   UI 初始化
   ----------------------------------------------------------- */
void StatsWindow::setupUI()
{
    resize(1000, 700);
    QVBoxLayout *v = new QVBoxLayout(this);

    // ===============================
    //        IPv6 占比折线图
    // ===============================
    ratioChart = new QChart;
    ratioSeries = new QLineSeries;

    ratioChart->addSeries(ratioSeries);
    ratioChart->legend()->hide();
    ratioChart->setTitle("IPv6 占比（过去 24 小时）");

    ratioAxisX = new QValueAxis;
    ratioAxisX->setLabelFormat("%H:%M:%S");
    ratioAxisX->setTitleText("时间");

    ratioAxisY = new QValueAxis;
    ratioAxisY->setRange(0, 100);
    ratioAxisY->setTitleText("占比 %");

    ratioChart->addAxis(ratioAxisX, Qt::AlignBottom);
    ratioChart->addAxis(ratioAxisY, Qt::AlignLeft);
    ratioSeries->attachAxis(ratioAxisX);
    ratioSeries->attachAxis(ratioAxisY);

    QChartView *ratioView = new QChartView(ratioChart);
    ratioView->setRenderHint(QPainter::Antialiasing);

    // Tooltip（折线图）
    connect(ratioSeries, &QLineSeries::hovered,
            this,
            [=](const QPointF &p, bool state){
                if (state) {
                    QString txt =
                        u"时间："_s +
                        QDateTime::fromMSecsSinceEpoch((qint64)p.x()).toString("HH:mm:ss")
                        + u"\nIPv6 占比："_s +
                        QString::number(p.y(), 'f', 2) + "%";

                    QToolTip::showText(QCursor::pos(), txt);
                }
            });

    // ===============================
    //        协议数量柱状图
    // ===============================
    barChart = new QChart;
    barSeries = new QBarSeries;

    barSet = new QBarSet("数量");
    barSet->append({0,0,0,0,0,0}); // IPv4,IPv6,TCP,UDP,ARP,DNS
    barSeries->append(barSet);

    QStringList categories = {"IPv4", "IPv6", "TCP", "UDP", "ARP", "DNS"};

    QBarCategoryAxis *axisX = new QBarCategoryAxis;
    axisX->append(categories);

    QValueAxis *axisY = new QValueAxis;
    axisY->setTitleText("数量");
    axisY->setRange(0, 100);

    barChart->addSeries(barSeries);
    barChart->setAxisX(axisX, barSeries);
    barChart->setAxisY(axisY, barSeries);
    barChart->setTitle("协议统计柱状图");
    barChart->legend()->setVisible(true);

    // 柱状图 tooltip
    connect(barSet, &QBarSet::hovered,
            this,
            [=](bool state, int index){
                if (state) {
                    QStringList cats = {"IPv4","IPv6","TCP","UDP","ARP","DNS"};
                    QString txt = cats[index] + ": " + QString::number(barSet->at(index));
                    QToolTip::showText(QCursor::pos(), txt);
                }
            });

    QChartView *barView = new QChartView(barChart);
    barView->setRenderHint(QPainter::Antialiasing);

    runtimeLabel = new QLabel("程序已运行：00:00:00");

    v->addWidget(ratioView, 2);
    v->addWidget(barView, 1);
    v->addWidget(runtimeLabel);
}

/* -----------------------------------------------------------
   采样函数（每 2 秒调用）
   ----------------------------------------------------------- */
void StatsWindow::onSample()
{
    StatsSnapshot s = get_protocol_stats();

    // ===============================
    //     更新柱状图（动态缩放 Y 轴）
    // ===============================
    barSet->replace(0, s.ipv4);
    barSet->replace(1, s.ipv6);
    barSet->replace(2, s.tcp);
    barSet->replace(3, s.udp);
    barSet->replace(4, s.arp);
    barSet->replace(5, s.dns);

    // MSVC 无 initializer_list max → 手工取最大
    quint64 maxV = s.ipv4;
    maxV = std::max<quint64>(maxV, s.ipv6);
    maxV = std::max<quint64>(maxV, s.tcp);
    maxV = std::max<quint64>(maxV, s.udp);
    maxV = std::max<quint64>(maxV, s.arp);
    maxV = std::max<quint64>(maxV, s.dns);

    auto axisY = qobject_cast<QValueAxis*>(barChart->axisY(barSeries));
    if (axisY)
        axisY->setRange(0, maxV * 1.2 + 10);

    barChart->update();

    // ===============================
    //     更新 IPv6 占比折线图
    // ===============================
    qint64 now = QDateTime::currentMSecsSinceEpoch();

    double total = s.ipv4 + s.ipv6;
    double ratio = (total > 0) ? (s.ipv6 * 100.0 / total) : 0;

    // ---- 新增：每 10 分钟采样一个稳定点 ----
    static qint64 lastSampleTime = 0;
    const qint64 SAMPLE_INTERVAL = 10ll * 60 * 1000;   // 10 分钟

    bool needStore = false;

    // 第一次必存
    if (lastSampleTime == 0)
        needStore = true;
    // 达到采样间隔
    else if (now - lastSampleTime >= SAMPLE_INTERVAL)
        needStore = true;

    if (needStore) {
        ratioHistory.push_back({ now, ratio });
        lastSampleTime = now;
    }

    // ---- 最新实时点（不写入 ratioHistory）----
    latestPoint = { now, ratio };

    // 保留最近 24 小时的稳定点
    qint64 deadline = now - 24ll * 60 * 60 * 1000;
    while (!ratioHistory.empty() && ratioHistory.front().ts_ms < deadline)
        ratioHistory.pop_front();

    updateCharts();
}

/* -----------------------------------------------------------
   更新折线图
   ----------------------------------------------------------- */
void StatsWindow::updateCharts()
{
    ratioSeries->clear();

    // 原有逻辑：绘制稳定采样点
    for (auto &p : ratioHistory)
        ratioSeries->append(p.ts_ms, p.ratio);

    // ★ 新增：绘制实时最新点（不加入 ratioHistory）
    ratioSeries->append(latestPoint.ts_ms, latestPoint.ratio);

    qint64 now = QDateTime::currentMSecsSinceEpoch();
    ratioAxisX->setRange(now - 24ll*60*60*1000, now);
}

void StatsWindow::setRuntimeText(const QString &text)
{
    runtimeLabel->setText(text);
}
