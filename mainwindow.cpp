#include "mainwindow.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QHeaderView>
#include <QFileDialog>
#include <QStatusBar>
#include <QStandardItem>
#include <QThread>
#include <QMetaObject>
#include <thread>
#include <functional>
#include <future>



MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent),
    packetModel(nullptr),
    proxyModel(nullptr),
    timer(nullptr),
    statsWindow(nullptr),
    loadingPcap(false)
{
    setupUI();
    loadInterfaces();

    // Create (hidden) stats window
    statsWindow = new StatsWindow(nullptr);
    statsWindow->hide();

    // Timer for live capture update
    timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, &MainWindow::onTimerUpdate);

    runtimeTimer.start();
    runtimeUpdateTimer = new QTimer(this);
    runtimeUpdateTimer->setInterval(1000);

    connect(runtimeUpdateTimer, &QTimer::timeout, [this]() {
        qint64 sec = runtimeTimer.elapsed() / 1000;
        int h = sec / 3600;
        int m = (sec % 3600) / 60;
        int s = sec % 60;

        QString t = QString("程序已运行：%1:%2:%3")
                        .arg(h, 2, 10, QChar('0'))
                        .arg(m, 2, 10, QChar('0'))
                        .arg(s, 2, 10, QChar('0'));

        if (statsWindow)
            statsWindow->setRuntimeText(t);
    });

    runtimeUpdateTimer->start();

}

MainWindow::~MainWindow()
{
    if (statsWindow) {
        statsWindow->close();
        delete statsWindow;
        statsWindow = nullptr;
    }
}

void MainWindow::setupUI()
{
    resize(1200, 800);

    QWidget *center = new QWidget;
    QVBoxLayout *v = new QVBoxLayout(center);

    // --- 网卡选择 ---
    QHBoxLayout *ifaceLayout = new QHBoxLayout;
    ifaceCombo = new QComboBox;
    QPushButton *btnSelect = new QPushButton("选择网卡");
    ifaceLayout->addWidget(new QLabel("网卡："));
    ifaceLayout->addWidget(ifaceCombo);
    ifaceLayout->addWidget(btnSelect);
    connect(btnSelect, &QPushButton::clicked, this, &MainWindow::onSelectInterface);

    // --- 控制按钮 ---
    QHBoxLayout *ctrlLayout = new QHBoxLayout;
    btnStart = new QPushButton("开始抓包");
    btnStop = new QPushButton("停止抓包");
    btnStop->setEnabled(false);

    btnClear = new QPushButton("清空表格");
    btnShowStats = new QPushButton("查看统计");
    btnLoadPcap = new QPushButton("打开 PCAP 文件");

    ctrlLayout->addWidget(btnStart);
    ctrlLayout->addWidget(btnStop);
    ctrlLayout->addWidget(btnClear);
    ctrlLayout->addWidget(btnShowStats);
    ctrlLayout->addWidget(btnLoadPcap);

    connect(btnStart, &QPushButton::clicked, this, &MainWindow::onStartCapture);
    connect(btnStop, &QPushButton::clicked, this, &MainWindow::onStopCapture);
    connect(btnClear, &QPushButton::clicked, this, &MainWindow::onClearTable);
    connect(btnShowStats, &QPushButton::clicked, this, &MainWindow::onShowStats);
    connect(btnLoadPcap, &QPushButton::clicked, this, &MainWindow::onLoadPcap);

    // --- 筛选器 ---
    QHBoxLayout *filter = new QHBoxLayout;
    editSrc = new QLineEdit;
    editDst = new QLineEdit;
    comboProto = new QComboBox;
    comboProto->addItems({"", "TCP", "UDP", "ICMP", "DNS", "ARP", "IPv4", "IPv6"});

    QPushButton *btnApply = new QPushButton("应用筛选");
    connect(btnApply, &QPushButton::clicked, this, &MainWindow::onApplyFilter);

    filter->addWidget(new QLabel("源IP:"));
    filter->addWidget(editSrc);
    filter->addWidget(new QLabel("目的IP:"));
    filter->addWidget(editDst);
    filter->addWidget(new QLabel("协议:"));
    filter->addWidget(comboProto);
    filter->addWidget(btnApply);

    // --- 表格模型 ---
    packetModel = new QStandardItemModel(this);
    packetModel->setHorizontalHeaderLabels(
        {"序号", "时间戳", "源IP", "目的IP", "协议", "长度"});

    proxyModel = new PacketFilterProxy;
    proxyModel->setSourceModel(packetModel);

    // --- 表格 ---
    table = new QTableView;
    table->setModel(proxyModel);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->horizontalHeader()->setStretchLastSection(true);
    table->verticalHeader()->setVisible(false);
    connect(table, &QTableView::clicked, this, &MainWindow::onRowClicked);

    // --- 包详情 ---
    detailView = new QTextEdit;
    rawView = new QTextEdit;
    detailView->setReadOnly(true);
    rawView->setReadOnly(true);

    QSplitter *spl = new QSplitter(Qt::Horizontal);
    spl->addWidget(detailView);
    spl->addWidget(rawView);

    v->addLayout(ifaceLayout);
    v->addLayout(ctrlLayout);
    v->addLayout(filter);
    v->addWidget(table, 3);
    v->addWidget(spl, 2);

    setCentralWidget(center);
    statusBar()->showMessage("Ready");
}

void MainWindow::loadInterfaces()
{
    auto ifs = get_interfaces();
    ifaceCombo->clear();
    for (auto &i : ifs) {
        QString text = QString::fromStdString(i.name + " (" + i.description + ")");
        ifaceCombo->addItem(text, QString::fromStdString(i.name));
    }
}

void MainWindow::onSelectInterface()
{
    QString name = ifaceCombo->currentData().toString();
    statusBar()->showMessage("已选择网卡：" + name);
}

void MainWindow::onStartCapture()
{
    QString name = ifaceCombo->currentData().toString();
    if (name.isEmpty()) {
        statusBar()->showMessage("请选择网卡");
        return;
    }

    loadingPcap = false;

    if (!start_capture(name.toStdString())) {
        statusBar()->showMessage("启动抓包失败");
        return;
    }

    btnStart->setEnabled(false);
    btnStop->setEnabled(true);
    timer->start(50);

    statusBar()->showMessage("正在抓包...");
}

void MainWindow::onStopCapture()
{
    timer->stop();
    stop_capture();

    btnStart->setEnabled(true);
    btnStop->setEnabled(false);
    statusBar()->showMessage("已停止抓包");
}

void MainWindow::onClearTable()
{
    packetModel->removeRows(0, packetModel->rowCount());
    detailView->clear();
    rawView->clear();
    statusBar()->showMessage("表格已清空");
}

void MainWindow::addPacketToTable(const ParsedPacket &pkt, qint64 indexer_idx, bool scroll)
{
    QList<QStandardItem*> row;
    globalPacketCounter++;
    int nextIndex = globalPacketCounter;

    row << new QStandardItem(QString::number(nextIndex));
    row << new QStandardItem(QString::fromStdString(pkt.timestamp));
    row << new QStandardItem(QString::fromStdString(pkt.src_ip));
    row << new QStandardItem(QString::fromStdString(pkt.dst_ip));
    row << new QStandardItem(QString::fromStdString(pkt.protocol));
    row << new QStandardItem(QString::number(pkt.length));

    packetModel->appendRow(row);


    QStandardItem *first = packetModel->item(packetModel->rowCount() - 1, 0);
    if (first) {
        first->setData((qint64)indexer_idx, Qt::UserRole + 10);

        if (indexer_idx == -1) {
            first->setData(QString::fromStdString(pkt.detail_text), Qt::UserRole + 1);
            first->setData(QString::fromStdString(pkt.raw_hex), Qt::UserRole + 2);
        } else {

            first->setData(QString(), Qt::UserRole + 1);
            first->setData(QString(), Qt::UserRole + 2);
        }
    }

    if (scroll) {
        QModelIndex lastIdx = packetModel->index(packetModel->rowCount() - 1, 0);
        QModelIndex proxyIdx = proxyModel->mapFromSource(lastIdx);
        table->scrollTo(proxyIdx);
    }


    if (loadingPcap)
        return;

    // --- 保留最大 n 行，超过自动删除旧的 ---
    const int MAX_ROWS = 2000;
    int exceed = packetModel->rowCount() - MAX_ROWS;

    if (exceed > 0) {
        table->setUpdatesEnabled(false);

        // 一次性删除多行，比 removeRow(0) 快很多
        packetModel->removeRows(0, exceed);

        table->setUpdatesEnabled(true);
    }

}

void MainWindow::onTimerUpdate()
{
    auto packets = get_parsed_packets();
    if (packets.empty()) return;

    // 暂时关闭 UI 更新，提高性能
    table->setUpdatesEnabled(false);

    for (auto &pkt : packets) {
        addPacketToTable(pkt, -1, false); // scroll=false，避免重复刷新
    }

    // 最后 scroll 一次即可
    QModelIndex lastIdx = packetModel->index(packetModel->rowCount() - 1, 0);
    table->scrollTo(proxyModel->mapFromSource(lastIdx));

    table->setUpdatesEnabled(true);
}

void MainWindow::onRowClicked(const QModelIndex &index)
{

    QModelIndex srcIndex = proxyModel->mapToSource(index);
    int srcRow = srcIndex.row();
    if (srcRow < 0) return;

    QStandardItem *it = packetModel->item(srcRow, 0);
    if (!it) return;

    qint64 idxer_id = it->data(Qt::UserRole + 10).toLongLong();


    if (idxer_id >= 0) {

        QString cachedDetail = it->data(Qt::UserRole + 1).toString();
        QString cachedRaw = it->data(Qt::UserRole + 2).toString();
        if (!cachedDetail.isEmpty() || !cachedRaw.isEmpty()) {

            detailView->setPlainText(cachedDetail);
            rawView->setPlainText(cachedRaw);
            return;
        }

        detailView->setPlainText(QStringLiteral("解析中..."));
        rawView->clear();

        qint64 targetIdx = idxer_id;
        std::thread([this, targetIdx, srcRow]() {
            ParsedPacket out;
            bool ok = false;
            try {
                ok = pcap_indexer_parse_full((size_t)targetIdx, out);
            } catch (...) {
                ok = false;
            }

            if (!ok) {

                QString detail = QStringLiteral("<parse failed>");
                QString raw = QString();
                QString src = QString::fromStdString(out.src_ip);
                QString dst = QString::fromStdString(out.dst_ip);
                QString proto = QString::fromStdString(out.protocol);
                QMetaObject::invokeMethod(this, "onIndexParseDone", Qt::QueuedConnection,
                                          Q_ARG(int, (int)targetIdx),
                                          Q_ARG(QString, detail),
                                          Q_ARG(QString, raw),
                                          Q_ARG(QString, src),
                                          Q_ARG(QString, dst),
                                          Q_ARG(QString, proto));
                return;
            }


            QString detail = QString::fromStdString(out.detail_text);
            QString raw = QString::fromStdString(out.raw_hex);
            QString src = QString::fromStdString(out.src_ip);
            QString dst = QString::fromStdString(out.dst_ip);
            QString proto = QString::fromStdString(out.protocol);

            QMetaObject::invokeMethod(this, "onIndexParseDone", Qt::QueuedConnection,
                                      Q_ARG(int, (int)targetIdx),
                                      Q_ARG(QString, detail),
                                      Q_ARG(QString, raw),
                                      Q_ARG(QString, src),
                                      Q_ARG(QString, dst),
                                      Q_ARG(QString, proto));
        }).detach();

        return;
    }

    QString detail = it->data(Qt::UserRole + 1).toString();
    QString raw = it->data(Qt::UserRole + 2).toString();
    if (detailView->toPlainText() != detail)
        detailView->setPlainText(detail);

    if (rawView->toPlainText() != raw)
        rawView->setPlainText(raw);
}

void MainWindow::onIndexParseDone(int indexer_idx,
                                  const QString &detail,
                                  const QString &raw,
                                  const QString &src,
                                  const QString &dst,
                                  const QString &proto)
{
    Q_UNUSED(indexer_idx);

    int rows = packetModel->rowCount();
    int foundRow = -1;
    for (int r = 0; r < rows; ++r) {
        QStandardItem *it = packetModel->item(r, 0);
        if (!it) continue;
        qint64 val = it->data(Qt::UserRole + 10).toLongLong();
        if ((qint64)val == (qint64)indexer_idx) {
            foundRow = r;
            break;
        }
    }
    if (foundRow < 0) {
        detailView->setPlainText(detail);
        rawView->setPlainText(raw);
        return;
    }

    QStandardItem *it = packetModel->item(foundRow, 0);
    if (it) {
        it->setData(detail, Qt::UserRole + 1);
        it->setData(raw, Qt::UserRole + 2);
    }

    detailView->setPlainText(detail);
    rawView->setPlainText(raw);

    QModelIndex idxSrc = packetModel->index(foundRow, 2);
    QModelIndex idxDst = packetModel->index(foundRow, 3);
    QModelIndex idxProto = packetModel->index(foundRow, 4);

    if (!src.isEmpty()) packetModel->setData(idxSrc, src);
    if (!dst.isEmpty()) packetModel->setData(idxDst, dst);
    if (!proto.isEmpty()) packetModel->setData(idxProto, proto);
}

void MainWindow::onApplyFilter()
{
    proxyModel->srcFilter = editSrc->text();
    proxyModel->dstFilter = editDst->text();
    proxyModel->protoFilter = comboProto->currentText();
    proxyModel->reapplyFilter();
}

void MainWindow::onShowStats()
{
    if (!statsWindow)
        statsWindow = new StatsWindow();

    if (!statsWindow->isVisible()) {
        statsWindow->show();
    }
    statsWindow->raise();
    statsWindow->activateWindow();
}

void MainWindow::onLoadPcap()
{
    QString file = QFileDialog::getOpenFileName(
        this, "选择 PCAP 文件", "", "PCAP Files (*.pcap *.pcapng)");

    if (file.isEmpty())
        return;

    loadingPcap = true;

    onClearTable();

    std::vector<ParsedPacket> summaries = load_pcap_indexed(file.toStdString());

    for (size_t i = 0; i < summaries.size(); ++i) {
        addPacketToTable(summaries[i], (qint64)i, false);
    }

    table->scrollToBottom();
    statusBar()->showMessage("已加载 PCAP：" + file);
}
