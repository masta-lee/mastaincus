export const zhCN = {
  title: '日对账工作台', description: '按业务日汇总充值、余额流水、实例扣费、退款审批和托管收益。', date: '对账日期',
  run: '运行对账', running: '对账中…', runDone: '财务对账已完成', loadFailed: '无法读取财务对账，请重试。', runFailed: '财务对账未确认完成，请刷新核对。',
  status: '对账状态', recharge: '成功充值', balanceLogs: '余额流水', billing: '实例扣费', discrepancies: '差异项', idempotent: '重跑不会重复写入',
  count: '{count} 条', transactions: '{count} 笔', exportTitle: 'CSV 导出', exportHint: '导出已脱敏，不含回调原文、支付密钥、令牌或密码。',
  export: '导出{type}', exporting: '导出中…', exportFailed: '无法导出对账数据，请重试。', handle: '差异处理', handleHint: '确认或忽略差异，处理人和备注会保留。',
  noDiscrepancies: '没有发现差异', normalResult: '当前业务日对账结果正常。', user: '用户', source: '来源', amount: '金额', handledBy: '处理人',
  handlingStatus: '处理状态', note: '处理备注', notePlaceholder: '填写处理结论或忽略原因', save: '保存处理结果', saving: '保存中…', saved: '差异项已更新', saveFailed: '差异处理未确认保存，请刷新核对。',
  noResult: '尚未生成这一天的对账结果', createHint: '运行对账以生成当天的对账任务。',
  statuses: { normal: '正常', discrepancy: '差异', confirmed: '已确认', ignored: '已忽略' },
  itemTypes: { recharge_missing_balance_log: '成功充值未入账', orphan_balance_log: '流水缺少来源', delivered_instance_missing_billing: '交付缺少扣费', approved_adjustment_missing_balance_log: '审批缺少流水' },
  exports: { orders: '订单', balance_logs: '余额流水', hosting_income: '托管收益', adjustments: '调账审批' }
}
export const zhTW = {
  title: '每日對帳工作台', description: '按營業日彙總儲值、餘額紀錄、執行個體扣款、退款審核和託管收益。', date: '對帳日期',
  run: '執行對帳', running: '對帳中…', runDone: '財務對帳已完成', loadFailed: '無法讀取財務對帳，請重試。', runFailed: '尚未確認對帳完成，請重新整理確認。',
  status: '對帳狀態', recharge: '成功儲值', balanceLogs: '餘額紀錄', billing: '執行個體扣款', discrepancies: '差異項目', idempotent: '重新執行不會重複寫入',
  count: '{count} 筆', transactions: '{count} 筆', exportTitle: 'CSV 匯出', exportHint: '匯出資料已去識別化，不含回呼原文、支付金鑰、權杖或密碼。',
  export: '匯出{type}', exporting: '匯出中…', exportFailed: '無法匯出對帳資料，請重試。', handle: '差異處理', handleHint: '確認或忽略差異，處理人和備註會保留。',
  noDiscrepancies: '未發現差異', normalResult: '目前營業日對帳結果正常。', user: '使用者', source: '來源', amount: '金額', handledBy: '處理人',
  handlingStatus: '處理狀態', note: '處理備註', notePlaceholder: '填寫處理結論或忽略原因', save: '儲存處理結果', saving: '儲存中…', saved: '差異項目已更新', saveFailed: '尚未確認儲存差異處理，請重新整理確認。',
  noResult: '尚未產生當天的對帳結果', createHint: '執行對帳以產生當天的對帳工作。',
  statuses: { normal: '正常', discrepancy: '差異', confirmed: '已確認', ignored: '已忽略' },
  itemTypes: { recharge_missing_balance_log: '成功儲值未入帳', orphan_balance_log: '紀錄缺少來源', delivered_instance_missing_billing: '交付缺少扣款', approved_adjustment_missing_balance_log: '審核缺少紀錄' },
  exports: { orders: '訂單', balance_logs: '餘額紀錄', hosting_income: '託管收益', adjustments: '調帳審核' }
}
export const en = {
  title: 'Daily reconciliation', description: 'Review recharges, balance entries, instance charges, refund approvals and hosting income for a business day.', date: 'Business date',
  run: 'Run reconciliation', running: 'Reconciling…', runDone: 'Financial reconciliation completed', loadFailed: 'Could not load reconciliation. Retry.', runFailed: 'Reconciliation was not confirmed completed. Refresh to check.',
  status: 'Reconciliation status', recharge: 'Successful recharges', balanceLogs: 'Balance entries', billing: 'Instance charges', discrepancies: 'Discrepancies', idempotent: 'Rerunning does not duplicate entries',
  count: '{count} entries', transactions: '{count} transactions', exportTitle: 'CSV export', exportHint: 'Exports are redacted and contain no raw callbacks, payment keys, tokens or passwords.',
  export: 'Export {type}', exporting: 'Exporting…', exportFailed: 'Could not export reconciliation. Retry.', handle: 'Resolve discrepancies', handleHint: 'Confirm or ignore discrepancies. Handler and notes are retained.',
  noDiscrepancies: 'No discrepancies', normalResult: 'The selected business day reconciles correctly.', user: 'User', source: 'Source', amount: 'Amount', handledBy: 'Handled by',
  handlingStatus: 'Resolution status', note: 'Resolution note', notePlaceholder: 'Enter the resolution or reason for ignoring', save: 'Save resolution', saving: 'Saving…', saved: 'Discrepancy updated', saveFailed: 'The resolution was not confirmed saved. Refresh to check.',
  noResult: 'No reconciliation for this day yet', createHint: 'Run reconciliation to create the daily report.',
  statuses: { normal: 'Normal', discrepancy: 'Discrepancy', confirmed: 'Confirmed', ignored: 'Ignored' },
  itemTypes: { recharge_missing_balance_log: 'Paid recharge missing a balance entry', orphan_balance_log: 'Balance entry missing its source', delivered_instance_missing_billing: 'Delivery missing its charge', approved_adjustment_missing_balance_log: 'Approved adjustment missing a balance entry' },
  exports: { orders: 'orders', balance_logs: 'balance entries', hosting_income: 'hosting income', adjustments: 'adjustment approvals' }
}
